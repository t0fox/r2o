//! Основная логика прокси: маршрутизация, мост повторного шифрования, резервный вариант TCP.
//!
//! Поток для каждого входящего клиентского соединения:
//!
//! ```text
//!  Клиент Telegram
//!       │  MTProto (порт 1443) или SOCKS5
//!       ▼
//!  [inbound::serve]   ← рукопожатие слушателя даёт Session:
//!       │                DC, кадрирование, обфускация клиента
//!       ▼
//!  [select_upstream]  ← резервная лестница: пул/прямой WebSocket,
//!       │                Cloudflare Worker, Cloudflare proxy (H2/WS), вышестоящий
//!       │                MTProto-прокси и, наконец, прямой TCP
//!       ▼
//!  [bridge_ws / bridge_relay / cf_h2::bridge]  ← двунаправленное повторное шифрование
//! ```
//!
//! Маршрутизация и мост намеренно разделены: [`select_upstream`] владеет всей резервной лестницей и
//! возвращает подключенный восходящий поток, поэтому собственные половины чтения/записи клиента
//! всегда должны быть перемещены только в один вызов моста.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cipher::StreamCipher;
use futures_util::{FutureExt, SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tracing::{debug, info, warn};
use tungstenite::Message;

use crate::config::{Config, MtProtoProxy, UpstreamTier};
use crate::crypto::{
    AesCtr256, ProtoTag, build_raw_ciphers, generate_client_handshake, generate_relay_init,
};
use crate::faketls::{
    build_faketls_client_hello, drain_faketls_server_hello, read_tls_appdata,
    sign_faketls_client_hello, write_tls_appdata, write_tls_client_init,
};
use crate::inbound::mtproto::MtProto;
use crate::inbound::{
    self, CLIENT_READ_BUF_SIZE, ClientReader, ClientWriter, INITIAL_READ_BUF_SIZE, Session,
};
use crate::outbound::OutboundConnector;
use crate::pool::{CfTarget, CfTier, WsPool};
use crate::router::{BridgeEnd, RouteRequest, RouterUpstream, WorkerPort, WsObserver};
use crate::runtime::{AbortOnDrop, Runtime};
use crate::splitter::MsgSplitter;
use crate::ws_client::{
    CfDialOpts, CooldownMap, TgWsStream, WsAttempt, cf_record, connect_cf_worker,
    connect_cf_ws_for_dc_with_outbound_ordered, connect_ws_for_dc_with_outbound, media_tag,
};

type TcpReader = OwnedReadHalf;
type TcpWriter = OwnedWriteHalf;

/// Максимальное чтение загрузки простого TCP. Загрузка и загрузка FakeTLS обеспечивают такой же
/// дополнительный запас записи, как и входящее рукопожатие.
const RELAY_BUF_SIZE: usize = 16 * 1024;
/// Транспортная обфускация клиентского направления; `None` для простой транспортировки.
struct ClientCipher(Option<AesCtr256>);

impl ClientCipher {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        if let Some(cipher) = &mut self.0 {
            cipher.apply_keystream(data);
        }
    }
}

struct BridgeCiphers {
    clt_dec: ClientCipher,
    clt_enc: ClientCipher,
    tg_enc: AesCtr256,
    tg_dec: AesCtr256,
}

// ─── Кулдауны при неудачах ─────────────────────────────────────────────────────

/// Время восстановления каждого DC для прямого пути WebSocket, определяемого `(dc, is_media)`.
/// Также имеет более длительное время восстановления «все домены перенаправлены».
static WS_FAIL: CooldownMap<(u32, bool)> = CooldownMap::new();
/// Время восстановления для каждого IP-адреса, определяемое адресом `--dc-ip`, время ожидания
/// которого истекло.
///
/// Нарочно грубее, чем `WS_FAIL`. `WS_FAIL` говорит: «WebSocket этого контроллера домена недоволен,
/// проверьте его с помощью короткого тайм-аута»; этот говорит: «TCP по этому адресу вообще не
/// завершается», так выглядит IP-адрес, заблокированный DPI, и не меняется в течение нескольких
/// часов. Каждый контроллер домена, использующий этот адрес, затем полностью пропускает прямой путь
/// вместо того, чтобы платить тайм-аут подключения.
static IP_FAIL: CooldownMap<String> = CooldownMap::new();
/// Время восстановления для прокси-серверов MTProto для каждого восходящего потока, ключевое
/// значение которого составляет `host:port`.
static UPSTREAM_FAIL: CooldownMap<String> = CooldownMap::new();
/// Время восстановления каждого рабочего для пути Cloudflare Worker.
static CF_WORKER_FAIL: CooldownMap<String> = CooldownMap::new();

pub(crate) fn direct_refill_allowed(target_ip: &str) -> bool {
    !IP_FAIL.active(target_ip)
}

fn upstream_key(host: &str, port: u16) -> String {
    format!("{}:{}", host, port)
}

// ─── Зонд с охлаждаемым адресом ──────────────────────────────────────────────────

/// Адреса `--dc-ip`, на которых ожидает [`IpProbe`].
static IP_PROBES: StdMutex<BTreeSet<String>> = StdMutex::new(BTreeSet::new());

/// Решает, вне пути клиента, когда вернется охлажденный адрес `--dc-ip`.
///
/// Без него время восстановления просто заканчивалось, и следующий пришедший клиент набирал адрес
/// по полному таймауту соединения. На ящике, адрес которого остается темным, это был один клиент в
/// час, ровно десять секунд молчания, которого не ждет собственная проверка прокси Telegram (#
/// 148). Таким образом, вход удерживается столько, сколько нужно зонду, и только зонд его
/// завершает: ответ очищает его, другой тайм-аут снова активирует его.
///
/// Собственное прямое соединение клиента по-прежнему очищает его, как и раньше — повторная проверка
/// «каждый неудачный возврат» и путь без резервного возврата оба набираются независимо — и зонд,
/// который обнаруживает, что его запись пропала, просто останавливается.
struct IpProbe {
    runtime: Arc<Runtime>,
    ip: String,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    connect_timeout: Duration,
    cooldown: Duration,
}

/// Освобождает адрес из [`IP_PROBES`], однако его проверка завершается, в том числе среда
/// выполнения удаляет задачу при завершении работы — в противном случае специалист по внедрению,
/// который перезапускает прокси-сервер в том же процессе, никогда больше не будет проверять этот
/// адрес.
struct IpProbeGuard(String);

impl Drop for IpProbeGuard {
    fn drop(&mut self) {
        IP_PROBES.lock().unwrap().remove(&self.0);
    }
}

impl IpProbe {
    /// Как долго по истечении времени восстановления сохраняется запись: достаточно для завершения
    /// одной проверки, поэтому клиент, прибывающий в середине проверки, все равно перешагивает
    /// адрес.
    fn grace(&self) -> Duration {
        self.connect_timeout * 2
    }

    /// Запустите или продлите время восстановления и убедитесь, что зонд ждет его окончания.
    fn arm(self) {
        // `--ip-fail-cooldown 0` отключает пропуск; нет окна для закрытия зонда.
        if self.cooldown.is_zero() {
            return;
        }

        IP_FAIL.set(self.ip.clone(), self.cooldown + self.grace());
        if !IP_PROBES.lock().unwrap().insert(self.ip.clone()) {
            return;
        }

        let guard = IpProbeGuard(self.ip.clone());
        tokio::spawn(async move {
            let _guard = guard;
            self.run().await;
        });
    }

    async fn run(self) {
        let media = media_tag(self.is_media);
        loop {
            tokio::time::sleep(self.cooldown).await;
            if !IP_FAIL.active(&self.ip) {
                return;
            }

            let attempt = tokio::time::timeout(
                self.grace(),
                connect_ws_for_dc_with_outbound(
                    &self.ip,
                    self.runtime.websocket_dc(self.dc),
                    self.is_media,
                    self.skip_tls_verify,
                    self.connect_timeout,
                    self.runtime.outbound(),
                    self.runtime.fronting_domain(),
                ),
            )
            .await;
            // Тот же вердикт приходит `direct_ws`: только соединение, у которого истекло время,
            // говорит, что адрес все еще темный.
            let still_dark = attempt.map_or(true, |a| a.ws.is_none() && a.connect_timed_out);

            if !IP_FAIL.active(&self.ip) {
                return;
            }
            if !still_dark {
                IP_FAIL.clear(&self.ip);
                info!(
                    "DC{}{} background probe: {} answers again, cooldown cleared",
                    self.dc, media, self.ip
                );
                return;
            }

            IP_FAIL.set(self.ip.clone(), self.cooldown + self.grace());
            info!(
                "DC{}{} background probe: {} still times out, cooldown {}s",
                self.dc,
                media,
                self.ip,
                self.cooldown.as_secs()
            );
        }
    }
}

// ─── Балансировка домена Cloudflare ───────────────────────────────────────────

/// Круговой счетчик балансировки доменов CF (`--cf-balance`).
static CF_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);
/// Круговой счетчик для балансировки домена CF Worker (`--cf-balance`).
static CF_WORKER_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn balance_offset(domains: &[String], enabled: bool, counter: &AtomicUsize) -> usize {
    let n = domains.len();
    if !enabled || n <= 1 {
        return 0;
    }

    counter.fetch_add(1, Ordering::Relaxed) % n
}

fn domain_order(domains: &[String], first: usize) -> impl Iterator<Item = &str> {
    (0..domains.len()).map(move |offset| domains[(first + offset) % domains.len()].as_str())
}

// ─── Обработчик клиента ──────────────────────────────────────────────────────────

/// Таймауты подключения и время восстановления сбоев для одного соединения, решенные в конфигурации
/// CLI/env.
struct Timeouts {
    ws_connect: Duration,
    ws_fail_probe: Duration,
    ws_fail_cooldown: Duration,
    ws_redirect_cooldown: Duration,
    ip_fail_cooldown: Duration,
    tcp_fallback: Duration,
    upstream_connect: Duration,
    upstream_fail_cooldown: Duration,
    cf_connect: Duration,
    cf_fail_cooldown: Duration,
}

impl Timeouts {
    fn from_config(config: &Config) -> Self {
        Self {
            ws_connect: Duration::from_secs(config.ws_connect_timeout),
            ws_fail_probe: Duration::from_secs(config.ws_fail_probe_timeout),
            ws_fail_cooldown: Duration::from_secs(config.ws_fail_cooldown),
            ws_redirect_cooldown: Duration::from_secs(config.ws_redirect_cooldown),
            ip_fail_cooldown: Duration::from_secs(config.ip_fail_cooldown),
            tcp_fallback: Duration::from_secs(config.tcp_fallback_timeout),
            upstream_connect: Duration::from_secs(config.upstream_connect_timeout),
            upstream_fail_cooldown: Duration::from_secs(config.upstream_fail_cooldown),
            cf_connect: Duration::from_secs(config.cf_connect_timeout),
            cf_fail_cooldown: Duration::from_secs(config.cf_fail_cooldown),
        }
    }
}

/// Комплексная обработка одного клиента-прослушивателя MTProto.
///
/// `config` является общим, а не принадлежащим ему: он доступен только для чтения в течение всей
/// жизни процесса, и клонирование его для каждого соединения означало копирование каждого
/// секретного списка и списка доменов — в случае с `--default-domains` это несколько десятков
/// `String` на пути приема.
pub async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
) {
    let runtime = Arc::clone(pool.runtime());
    handle_client_with_runtime(stream, peer, config, pool, runtime).await;
}

/// То же, что и [`handle_client`], но использует предоставленный контекст времени выполнения для
/// общей исходящей маршрутизации и метаданных DC.
pub async fn handle_client_with_runtime(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) {
    inbound::serve(&MtProto, stream, peer, config, pool, runtime).await;
}

/// Маршрутизация и соединение клиента, входящее рукопожатие которого выполнено.
pub(crate) fn serve_session(
    label: SocketAddr,
    mut session: Session,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) -> impl Future<Output = ()> + Send {
    // Лестница маршрутизации содержит каждое резервное подтверждение связи TLS/WS, в то время как в
    // течение сеанса сохраняется только одна ветвь моста. Упакуйте недолговечную лестницу, а затем
    // упакуйте только фактически выбранный мост; в противном случае асинхронный конечный автомат
    // Rust навсегда резервирует место для их самых широких вариантов. Не `async fn`: его аргументы,
    // в том числе шифры сеанса, останутся в конечном автомате сеанса после перехода в лестницу.
    let idle_timeout = Duration::from_secs(config.client_idle_timeout);
    let activity = (!idle_timeout.is_zero()).then(|| session.track_activity());
    let ladder = Box::pin(select_bridge(label, session, config, pool, runtime));
    async move {
        let serve = async {
            if let Some(bridge) = ladder.await {
                bridge.await;
            }
        };
        if let Some(activity) = activity {
            tokio::select! {
                _ = serve => {}
                _ = activity.wait_for_idle(idle_timeout) => {
                    info!("[{}] session closed after {}s of inactivity", label, idle_timeout.as_secs());
                }
            }
        } else {
            serve.await;
        }
    }
}

// ─── Routing ─────────────────────────────────────────────────────────────────

async fn select_bridge(
    label: SocketAddr,
    mut session: Session,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) -> Option<Pin<Box<dyn Future<Output = ()> + Send>>> {
    #[cfg(target_os = "linux")]
    let mut intercepted = session.intercepted.take();
    #[cfg(target_os = "linux")]
    let header_len = intercepted.as_ref().map_or(0, |client| client.header.len());
    #[cfg(target_os = "linux")]
    let mut tried_tcp = false;
    #[cfg(target_os = "linux")]
    if let Some(intercepted) = &mut intercepted {
        use crate::transparent::relay;

        let destination = intercepted.destination;
        let timeout = Duration::from_secs(config.tcp_fallback_timeout);
        let Some(transport) = &session.transport else {
            let allows_tcp = |is_media| {
                config
                    .forced_upstreams(is_media)
                    .is_none_or(|tiers| tiers.contains(&UpstreamTier::Tcp))
            };
            if !intercepted.dc_idx.map_or_else(
                || allows_tcp(false) && allows_tcp(true),
                |dc| allows_tcp(dc < 0),
            ) {
                return None;
            }
            let observer = intercepted.tcp_observer.take();
            session
                .reader
                .replay(std::mem::take(&mut intercepted.header), 0);
            return Some(Box::pin(relay::dial_and_relay(
                label,
                destination,
                session.reader,
                session.writer,
                runtime,
                timeout,
                observer,
            )));
        };
        if config.forced_upstreams(transport.dc_idx < 0).is_none()
            && let Some(health) = &runtime.transparent
            && health.observe(destination, transport.dc_idx)
        {
            tried_tcp = true;
            let error =
                match relay::connect(destination, &runtime, timeout.min(Duration::from_secs(2)))
                    .await
                {
                    Ok(mut remote) => match relay::first_reply(
                        &mut remote,
                        &mut session.reader,
                        &mut intercepted.header,
                    )
                    .await
                    {
                        Ok((sent, first)) => {
                            debug!(%label, %destination, "using confirmed transparent TCP");
                            session
                                .reader
                                .replay(std::mem::take(&mut intercepted.header), sent);
                            return Some(Box::pin(relay::relay(
                                label,
                                destination,
                                session.reader,
                                session.writer,
                                remote,
                                (sent, first),
                                None,
                            )));
                        }
                        Err(relay::FirstReplyError::ClientClosed) => return None,
                        Err(relay::FirstReplyError::Upstream(error)) => error,
                    },
                    Err(error) => std::io::Error::other(error),
                };
            health.tcp_failed(destination);
            info!(%label, %destination, %error, "transparent TCP failed before reply; trying the upstream ladder");
        }
    }

    let transport = session.transport.as_ref()?;
    let dc_id = u32::from(transport.dc_idx.unsigned_abs());
    let is_media = transport.dc_idx < 0;
    #[cfg(target_os = "linux")]
    let worker_port = intercepted
        .as_ref()
        .map_or(WorkerPort::Standard, |session| session.worker_port);
    #[cfg(not(target_os = "linux"))]
    let worker_port = WorkerPort::Standard;
    let managed_target = if let Some(router) = &config.router {
        #[cfg(target_os = "linux")]
        let intercepted_target = intercepted.as_ref().map(|session| session.destination);
        #[cfg(not(target_os = "linux"))]
        let intercepted_target: Option<SocketAddr> = None;
        Some((
            intercepted_target.or_else(|| router.dc_destination(dc_id, is_media))?,
            intercepted_target.is_some(),
        ))
    } else {
        None
    };
    let router_request = managed_target.map(|(destination, intercepted_request)| RouteRequest {
        peer: label,
        destination,
        dc: dc_id,
        media: is_media,
        intercepted: intercepted_request,
        worker_port,
    });
    debug!(
        "[{}] handshake ok: DC{}{} proto={:?}",
        label,
        dc_id,
        media_tag(is_media),
        transport.proto
    );

    let route = Route {
        label,
        config: &config,
        runtime: &runtime,
        pool: &pool,
        timeouts: Timeouts::from_config(&config),
        dc: dc_id,
        is_media,
        media: media_tag(is_media),
        dc_idx: transport.dc_idx,
        proto: transport.proto,
        #[cfg(target_os = "linux")]
        intercepted_tcp: intercepted
            .as_ref()
            .map(|session| (session.destination, tried_tcp)),
    };
    let flush_grace = route
        .timeouts
        .ws_connect
        .max(route.timeouts.cf_connect)
        .max(route.timeouts.upstream_connect);
    #[cfg(target_os = "linux")]
    let header = intercepted.as_ref().map(|session| session.header.clone());
    #[cfg(target_os = "linux")]
    let buffered = header
        .as_ref()
        .is_some_and(|bytes| bytes.len() > header_len);
    #[cfg(not(target_os = "linux"))]
    let buffered = false;
    let dial = async {
        if let (Some(router), Some(request)) = (&config.router, router_request) {
            let selected = router.select_upstream(request).await?;
            return Some(match selected {
                RouterUpstream::Ws {
                    stream,
                    packet_framing,
                    observer,
                } => Upstream::RouterWs {
                    ws: stream,
                    framing: if packet_framing {
                        WsFraming::Packets
                    } else {
                        WsFraming::Tunnel
                    },
                    observer,
                },
                RouterUpstream::Media(bridge) => Upstream::RouterMedia(bridge),
                RouterUpstream::Tcp { observer } => Upstream::RouterTcp {
                    destination: request.destination,
                    observer,
                },
            });
        }
        select_upstream(&route, runtime.direct_dc_target(&config, dc_id)).await
    };
    let upstream = tokio::select! {
        upstream = dial => upstream?,
        _ = session.reader.wait_for_disconnect(flush_grace, buffered) => {
            debug!("[{}] DC{}{} client disconnected during upstream setup", label, dc_id, route.media);
            return None;
        }
    };

    #[cfg(target_os = "linux")]
    let upstream = if let Some(bytes) = header {
        match upstream {
            Upstream::RouterWs {
                ws,
                framing: WsFraming::Tunnel,
                observer,
            } if header_len == 64 && config.cf_worker_chunk_bytes == 0 => {
                let relay_init = bytes[..64].try_into().expect("checked transport header");
                if bytes.len() > header_len {
                    session.reader.replay(bytes, header_len);
                }
                observer.start(
                    transport.proto,
                    transport
                        .obfuscation
                        .as_ref()
                        .map(|(_, reply)| reply.clone()),
                );
                return Some(Box::pin(bridge_ws(
                    session.reader,
                    session.writer,
                    WsBridgeParams {
                        label,
                        ws,
                        framing: WsFraming::Tunnel,
                        relay_init,
                        ciphers: None,
                        proto: transport.proto,
                        dc: dc_id,
                        is_media,
                        observer: Some(observer),
                    },
                )));
            }
            Upstream::TransparentTcp(destination) => {
                session.reader.replay(bytes, 0);
                return Some(Box::pin(crate::transparent::relay::dial_and_relay(
                    label,
                    destination,
                    session.reader,
                    session.writer,
                    Arc::clone(&runtime),
                    route.timeouts.tcp_fallback,
                    None,
                )));
            }
            Upstream::RouterTcp {
                destination,
                observer,
            } => {
                session.reader.replay(bytes, 0);
                return Some(Box::pin(crate::transparent::relay::dial_and_relay(
                    label,
                    destination,
                    session.reader,
                    session.writer,
                    Arc::clone(&runtime),
                    route.timeouts.tcp_fallback,
                    Some(observer),
                )));
            }
            upstream => {
                if bytes.len() > header_len {
                    session.reader.replay(bytes, header_len);
                }
                upstream
            }
        }
    } else {
        upstream
    };

    // Стираем future'ы выбора маршрута и переносим в сессию только выбранный
    // релей. У H2 нет обфусцированного upstream-транспорта, а MTProxy уже
    // передал свои шифры во время рукопожатия.
    let reader = session.reader;
    let writer = session.writer;
    let proto = transport.proto;
    let dc_idx = transport.dc_idx;
    let (mut clt_dec, mut clt_enc) = match session.transport.take()?.obfuscation {
        Some((dec, enc)) => (Some(dec), Some(enc)),
        None => (None, None),
    };
    let (conn, kind, observer): (
        UpstreamConnection,
        &'static str,
        Option<Arc<dyn crate::router::TcpObserver>>,
    ) = match upstream {
        Upstream::RouterWs {
            ws,
            framing,
            observer,
        } => {
            if framing == WsFraming::Tunnel
                && config.cf_worker_chunk_bytes > 0
                && let (Some(router), Some(request)) = (config.router.clone(), router_request)
                && clt_dec.is_some()
                && clt_enc.is_some()
            {
                let (Some(clt_dec), Some(clt_enc)) = (clt_dec.take(), clt_enc.take()) else {
                    unreachable!("checked client ciphers above");
                };
                return Some(Box::pin(bridge_reconnecting_tunnel(
                    ReconnectingTunnelParams {
                        label,
                        reader,
                        writer,
                        router,
                        request,
                        clt_dec,
                        clt_enc,
                        proto,
                        dc: dc_id,
                        dc_idx,
                        is_media,
                        chunk_bytes: config.cf_worker_chunk_bytes,
                        ws,
                        observer,
                    },
                )));
            }
            let relay_init = generate_relay_init(proto, dc_idx);
            let (tg_enc, tg_dec) = build_raw_ciphers(&relay_init);
            return Some(Box::pin(bridge_ws(
                reader,
                writer,
                WsBridgeParams {
                    label,
                    ws,
                    framing,
                    relay_init,
                    ciphers: Some(BridgeCiphers {
                        clt_dec: ClientCipher(clt_dec),
                        clt_enc: ClientCipher(clt_enc),
                        tg_enc,
                        tg_dec,
                    }),
                    proto,
                    dc: dc_id,
                    is_media,
                    observer: Some(observer),
                },
            )));
        }
        Upstream::RouterMedia(bridge) => {
            return Some(
                if let (Some(decrypt), Some(encrypt), Some(reader), Some(writer)) = (
                    clt_dec,
                    clt_enc,
                    reader.into_proxy_reader(),
                    writer.into_proxy_writer(),
                ) {
                    bridge.relay(crate::router::MediaClient {
                        reader: Box::new(reader),
                        writer: Box::new(writer),
                        decrypt,
                        encrypt,
                        proto,
                    })
                } else {
                    Box::pin(async {})
                },
            );
        }
        Upstream::H2(lane) => {
            let bridge = crate::cf_h2::bridge(reader, writer, lane, proto, clt_dec, clt_enc);
            return Some(Box::pin(bridge.map(move |result| {
                info!(
                    "[{}] DC{} media HTTP/2 session closed: {}",
                    label,
                    dc_id,
                    result.err().as_deref().unwrap_or("finished")
                );
            })));
        }
        Upstream::Ws { ws, framing } => {
            let relay_init = generate_relay_init(proto, dc_idx);
            let (tg_enc, tg_dec) = build_raw_ciphers(&relay_init);
            return Some(Box::pin(bridge_ws(
                reader,
                writer,
                WsBridgeParams {
                    label,
                    ws,
                    framing,
                    relay_init,
                    ciphers: Some(BridgeCiphers {
                        clt_dec: ClientCipher(clt_dec),
                        clt_enc: ClientCipher(clt_enc),
                        tg_enc,
                        tg_dec,
                    }),
                    proto,
                    dc: dc_id,
                    is_media,
                    observer: None,
                },
            )));
        }
        Upstream::Mtproto(conn) => {
            let kind = if conn.faketls {
                "upstream FakeTLS"
            } else {
                "upstream"
            };
            (conn, kind, None)
        }
        Upstream::Tcp(dst) => {
            let conn = connect_tcp_fallback(&reader, &dst, &route).await?;
            (conn, "TCP", None)
        }
        Upstream::RouterTcp {
            destination,
            observer,
        } => {
            let Some(conn) =
                connect_tcp_fallback(&reader, &destination.ip().to_string(), &route).await
            else {
                observer.failed(false);
                return None;
            };
            observer.connected();
            (conn, "TCP", Some(observer))
        }
        #[cfg(target_os = "linux")]
        Upstream::TransparentTcp(_) => {
            unreachable!("transparent TCP relays the original transport")
        }
    };
    Some(Box::pin(bridge_relay(
        reader,
        writer,
        RelayParams {
            label,
            rem_reader: conn.reader,
            rem_writer: conn.writer,
            ciphers: BridgeCiphers {
                clt_dec: ClientCipher(clt_dec),
                clt_enc: ClientCipher(clt_enc),
                tg_enc: conn.enc,
                tg_dec: conn.dec,
            },
            faketls: conn.faketls,
            kind,
            dc: dc_id,
            is_media,
            observer,
        },
    )))
}

/// Выбранный для соединения upstream, готовый к мосту.
// Остальные слои (пул, `WsConnectResult`, мосты) передают `TgWsStream` без
// обёртки; бокс только здесь добавил бы лишнюю аллокацию на пути подключения.
#[allow(clippy::large_enum_variant)]
enum Upstream {
    RouterWs {
        ws: TgWsStream,
        framing: WsFraming,
        observer: Arc<dyn WsObserver>,
    },
    RouterMedia(Box<dyn crate::router::MediaBridge>),
    RouterTcp {
        destination: SocketAddr,
        observer: Arc<dyn crate::router::TcpObserver>,
    },
    H2(Arc<crate::cf_h2::Lane>),
    /// WebSocket в Telegram — напрямую, через прокси-сервер Cloudflare или через рабочий туннель
    /// Cloudflare. См. [`WsFraming`] о том, почему они не являются взаимозаменяемыми после
    /// соединения мостом.
    Ws {
        ws: TgWsStream,
        framing: WsFraming,
    },
    /// Восходящий прокси-сервер MTProto, простой или завернутый в FakeTLS.
    Mtproto(UpstreamConnection),
    /// В крайнем случае: прямое соединение TCP с этим IP-адресом Telegram DC.
    Tcp(String),
    #[cfg(target_os = "linux")]
    TransparentTcp(SocketAddr),
}

/// Как поток байтов клиента должен быть разрезан на сообщения WebSocket.
///
/// Два восходящих типа хотят противоположных вещей, и ошибки проявляются только под нагрузкой:
///
/// * Собственная конечная точка Telegram `/apiws` (напрямую или под управлением Cloudflare).
/// proxy) обрабатывает каждое сообщение WebSocket как один пакет MTProto, поэтому поток должен
/// пройти через [`MsgSplitter`].
/// * Cloudflare Worker — это необработанный туннель TCP — он записывает имя каждого сообщения.
/// полезная нагрузка прямо в сокет, поэтому границы здесь не имеют значения. Выравнивание пакетов
/// для него не просто бессмысленно, но и вредно: Cloudflare ограничивает сообщение WebSocket
/// значением 1 MiB, а при загрузке мультимедиа создаются пакеты MTProto намного дальше этого, что
/// приводит к разрыву соединения в середине передачи (Flowseal/tg-ws-proxy#1161, исправлено в
/// восходящем направлении в v1.9.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WsFraming {
    /// Одно сообщение WebSocket на пакет MTProto.
    Packets,
    /// Непрозрачный поток байтов, разбитый на фрагменты любого размера, считываемого клиентом.
    Tunnel,
}

/// Все, что нужно резервной лестнице для маршрутизации одного клиентского соединения.
struct Route<'a> {
    label: SocketAddr,
    config: &'a Config,
    runtime: &'a Arc<Runtime>,
    pool: &'a Arc<WsPool>,
    timeouts: Timeouts,
    dc: u32,
    is_media: bool,
    /// Кэшированный [`media_tag`] для этого контроллера домена, используемый в каждой строке
    /// журнала.
    media: &'static str,
    dc_idx: i16,
    proto: ProtoTag,
    #[cfg(target_os = "linux")]
    intercepted_tcp: Option<(SocketAddr, bool)>,
}

/// Пройдите по резервной лестнице и верните восходящий поток в мост или `None`, когда соединение
/// вообще не может быть маршрутизировано.
///
/// `target_ip` — это переопределение `--dc-ip` контроллера домена, если оно настроено
/// пользователем. Без него прямой путь WebSocket полностью пропускается и используется порядок
/// ссылок Python (Worker, CF proxy, восходящие прокси, затем TCP).
async fn select_upstream(route: &Route<'_>, target_ip: Option<&str>) -> Option<Upstream> {
    // ── Закрепленная лестница для каждого класса (--pinned-upstream / --pinned-media-upstream)
    // Заменяет оптовый порядок приоритетов по умолчанию, включая --cf-priority: пользователь
    // запросил именно эти уровни именно в этом порядке.
    if let Some(tiers) = route.config.forced_upstreams(route.is_media) {
        return route.pinned_ladder(tiers, target_ip).await;
    }

    let Some(target_ip) = target_ip else {
        // Каждая строка журнала уже содержит DC, поэтому причина должна указывать только на то,
        // чего не хватает.
        let reason = "no reachable --dc-ip target";
        let fallback = route.runtime.fallback_ip(route.dc);
        // Worker может подключиться к пользовательскому DC, даже если у этого хоста нет маршрута
        // IPv6.
        let Some(dst) = fallback.or_else(|| route.config.dc_target_ip(route.dc)) else {
            warn!(
                "[{}] DC{}{} {} — no fallback IP available",
                route.label, route.dc, route.media, reason
            );
            return None;
        };

        return route
            .fallback_chain(dst, reason)
            .await
            .or_else(|| fallback.and_then(|ip| route.tcp_fallback(ip, reason)));
    };

    // ── IP-адрес, у которого только что истекло время ожидания, перешагивается
    // ──────────────────────── IP-адрес постоянного тока, заблокированный DPI, не возвращается в
    // течение срока службы одного соединения, поэтому повторное тестирование его для каждого
    // соединения только добавляет тайм-аут соединения для каждого отдельного клиента - задержка,
    // из-за которой Telegram постоянно находится в состоянии «Соединение...». Пропускать стоит
    // только тогда, когда есть куда пойти; без отступления обреченная попытка по-прежнему остается
    // единственным доступным нам путем.
    let ip_cooling = IP_FAIL.active(target_ip) && route.has_fallback();
    if ip_cooling {
        let reason = "IP in cooldown";
        info!(
            "[{}] DC{}{} {} → skipping direct WS to {}",
            route.label, route.dc, route.media, reason, target_ip
        );

        // Перешагивается, а не списывается: если все резервные варианты также исчезли, адрес
        // получает шанс вернуться, а не оставлять клиента на пути raw-TCP до конца восстановления.
        // Именно это делает время восстановления самовосстанавливающимся: единственное, что его
        // очищает, — это прямое соединение, поэтому приходится что-то спрашивать.
        if let Some(upstream) = route.fallback_chain(target_ip, reason).await {
            return Some(upstream);
        }

        info!(
            "[{}] DC{}{} every fallback failed → re-probing {}",
            route.label, route.dc, route.media, target_ip
        );
    }

    // ── Сначала пул, затем новое соединение WebSocket ───────────────────────
    if let Some(upstream) = route.direct_ws_tier(target_ip).await {
        return Some(upstream);
    }

    // WS провалился (и сейчас находится в режиме восстановления) — пройдите оставшуюся часть
    // лестницы.
    let reason = "WS failed";
    if ip_cooling {
        // Повторное исследование, описанное выше, было последним, что осталось сделать: все
        // остальные уровни уже потерпели неудачу на пути, и с тех пор ничто не могло их
        // восстановить.
        return route.tcp_last_resort(target_ip, reason);
    }

    route
        .fallback_chain(target_ip, reason)
        .await
        .or_else(|| route.tcp_last_resort(target_ip, reason))
}

impl Route<'_> {
    /// Цепочка прямого WebSocket является общей для обеих цепочек: сначала пул, затем новое
    /// соединение (при настройке начинается с первой попытки).
    async fn direct_ws_tier(&self, target_ip: &str) -> Option<Upstream> {
        let pooled = self
            .pool
            .get(
                self.dc,
                self.is_media,
                target_ip,
                self.config.skip_tls_verify,
                direct_refill_allowed(target_ip),
            )
            .await;
        if let Some(ws) = pooled {
            info!(
                "[{}] DC{}{} → pool hit via {}",
                self.label, self.dc, self.media, target_ip
            );
            return Some(Upstream::Ws {
                ws,
                framing: WsFraming::Packets,
            });
        }

        self.direct_ws(target_ip).await.map(|ws| Upstream::Ws {
            ws,
            framing: WsFraming::Packets,
        })
    }

    /// Пройдите установленный пользователем порядок уровней (`--pinned-upstream` /
    /// `--pinned-media-upstream`) вместо лестницы по умолчанию.
    ///
    /// Каждый уровень работает с тем же пулом, временем восстановления и поведением фронта, что и в
    /// лестнице по умолчанию; побеждает первый уровень, создавший соединение. Уровень, который не
    /// настроен (или недоступен, например, `ws` для контроллера домена без цели `--dc-ip`),
    /// пропускается с помощью строки отладки: вывод плюс `--dc-ip` только для некоторых
    /// контроллеров домена является обычной настройкой, и предупреждение для каждого соединения
    /// будет только повторять то, что уже говорит `Target DC IPs` на баннере (#160). При сбое
    /// каждого из перечисленных уровней соединение разрывается: закрепление является добровольным,
    /// поэтому уровни, которые пользователь пропустил, не добавляются повторно в качестве
    /// резервных.
    ///
    /// Охлаждаемый адрес `--dc-ip` здесь также подчиняется двухступенчатому правилу лестницы по
    /// умолчанию: ступень `ws` проходит через нее, пока более поздняя ступень все еще может
    /// подключиться, и возвращается к нему, как только каждая ступень выходит из строя — см. блок
    /// ip-охлаждения `select_upstream`, который использует цепочка по умолчанию.
    ///
    /// Единственное отклонение от поведения времени восстановления по умолчанию находится на
    /// последнем уровне, который все еще может подключаться: ступени Worker и upstream-MTProto
    /// набирают время восстановления там, а не пропускают. В лестнице по умолчанию перезарядка дает
    /// только более быстрый переход к следующей ступени, а конечная ступень TCP всегда пытается; у
    /// булавки нет следующей ступени, поэтому соблюдение пропуска превратит один временный сбой в
    /// отключение на время восстановления, и для его устранения не останется ничего.
    async fn pinned_ladder(
        &self,
        tiers: &[UpstreamTier],
        target_ip: Option<&str>,
    ) -> Option<Upstream> {
        // Закрепленная лестница *заменяет* лестницу по умолчанию, поэтому она должна выполнять те
        // же два правила в отношении охлаждаемого адреса `--dc-ip`, что и `select_upstream`:
        // переступить через нее (в противном случае каждый клиент холодного пула будет ждать
        // `--ws-connect-timeout` дважды — один раз для каждой записи `kws`) и вернуться к нему,
        // когда любая другая закрепленная цепочка выйдет из строя.
        let mut cooled_ws = None;
        for (index, tier) in tiers.iter().enumerate() {
            let last_resort = !self.tier_attemptable_after(tiers, index + 1, target_ip);
            match tier {
                UpstreamTier::Ws => {
                    let Some(target_ip) = target_ip else {
                        debug!(
                            "[{}] DC{}{} pinned ws tier has no --dc-ip target, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    // Пропускать стоит только тогда, когда более поздняя ступень еще может
                    // подключиться; поскольку последняя ступенька, этот адрес является единственным
                    // выходом для клиента, и обреченная на провал попытка лучше удаления клиента.
                    if !last_resort && IP_FAIL.active(target_ip) {
                        let reason = "IP in cooldown";
                        info!(
                            "[{}] DC{}{} {} → skipping direct WS to {}",
                            self.label, self.dc, self.media, reason, target_ip
                        );
                        cooled_ws = Some(target_ip);
                        continue;
                    }
                    if let Some(upstream) = self.direct_ws_tier(target_ip).await {
                        return Some(upstream);
                    }
                }
                UpstreamTier::Cfworker => {
                    let Some(dst) = self
                        .runtime
                        .fallback_ip(self.dc)
                        .or_else(|| self.config.dc_target_ip(self.dc))
                    else {
                        debug!(
                            "[{}] DC{}{} pinned cfworker tier has no destination IP, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    if let Some(ws) = self.cf_worker(dst, "pinned", last_resort).await {
                        return Some(Upstream::Ws {
                            ws,
                            framing: WsFraming::Tunnel,
                        });
                    }
                }
                UpstreamTier::Cfproxy => {
                    if let Some(upstream) = self.cf_proxy_tier("pinned").await {
                        return Some(upstream);
                    }
                }
                UpstreamTier::Mtproto => {
                    if let Some(conn) = self.upstream_proxies("pinned", last_resort).await {
                        return Some(Upstream::Mtproto(conn));
                    }
                }
                UpstreamTier::Tcp => {
                    let Some(dst) = self.runtime.fallback_ip(self.dc).or(target_ip) else {
                        debug!(
                            "[{}] DC{}{} pinned tcp tier has no fallback IP, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    return self.tcp_fallback(dst, "pinned");
                }
            }
        }

        // Перешагнул, а не списал: прямое соединение — единственное, что сбрасывает кулдаун,
        // поэтому приходится что-то спрашивать. Каждая закрепленная ступенька теперь дала сбой, что
        // делает это последним шансом — необработанная ступень TCP, на которой лестница по
        // умолчанию оставляет клиента, отсюда не достигается, пин-код набирает именно то, что он
        // перечисляет.
        if let Some(target_ip) = cooled_ws {
            info!(
                "[{}] DC{}{} every pinned fallback failed → re-probing {}",
                self.label, self.dc, self.media, target_ip
            );
            if let Some(upstream) = self.direct_ws_tier(target_ip).await {
                return Some(upstream);
            }
        }

        warn!(
            "[{}] DC{}{} every pinned upstream failed",
            self.label, self.dc, self.media
        );
        None
    }

    /// Может ли какой-либо закрепленный уровень после `from` вообще создать соединение.
    ///
    /// Отражает собственные условия пропуска цепочек: `ws` требуется цель `--dc-ip`, Cloudflare и
    /// восходящие цепочки нуждаются в своей конфигурации, `tcp` нужен любой пункт назначения. Это
    /// то, что сообщает ступенькам с ограничением времени восстановления, являются ли они последним
    /// средством лестницы.
    fn tier_attemptable_after(
        &self,
        tiers: &[UpstreamTier],
        from: usize,
        target_ip: Option<&str>,
    ) -> bool {
        tiers[from..].iter().any(|tier| match tier {
            UpstreamTier::Ws => target_ip.is_some(),
            UpstreamTier::Cfworker => !self.config.cf_worker_domains().is_empty(),
            UpstreamTier::Cfproxy => !self.config.cf_domains.is_empty(),
            UpstreamTier::Mtproto => !self.config.mtproto_proxies.is_empty(),
            UpstreamTier::Tcp => target_ip.is_some() || self.runtime.fallback_ip(self.dc).is_some(),
        })
    }

    /// Cloudflare Worker → Cloudflare proxy → восходящая лестница MTProto, общая для обеих точек
    /// входа в резервную цепочку.
    ///
    /// `dst` — это IP-адрес Telegram DC, к которому Worker должен открыть свой туннель TCP.
    /// Возвращает `None`, когда каждый настроенный уровень завершился сбоем или был пропущен.
    async fn fallback_chain(&self, dst: &str, reason: &str) -> Option<Upstream> {
        if let Some(upstream) = self.cf_tiers(dst, reason).await {
            return Some(upstream);
        }

        self.upstream_proxies(reason, false)
            .await
            .map(Upstream::Mtproto)
    }

    /// Оба уровня Cloudflare расположены в порядке восходящего потока: сначала рабочий туннель,
    /// затем прокси-сервер Cloudflare.
    ///
    /// Сохраняется как один шаг, поэтому `--cf-priority` и резервный вариант после сбоя идут по
    /// одной и той же лестнице — установка только для рабочих, используемая для полного пропуска
    /// `--cf-priority` и выплаты полного тайм-аута прямого WS для каждого соединения, прежде чем
    /// достичь единственного рабочего пути.
    async fn cf_tiers(&self, dst: &str, reason: &str) -> Option<Upstream> {
        if let Some(ws) = self.cf_worker(dst, reason, false).await {
            return Some(Upstream::Ws {
                ws,
                framing: WsFraming::Tunnel,
            });
        }

        self.cf_proxy_tier(reason).await
    }

    /// Опишите соединение, которое пул должен открыть повторно, отключив то, которое только что
    /// работало.
    ///
    /// Переносится только один домен, а не весь список кандидатов: запасной открывается по заведомо
    /// исправному маршруту, а не повторно проходит лестницу в фоновом режиме, а домен, который
    /// перестает работать, просто перестает пополняться — встроенный путь по-прежнему проверяет
    /// каждого кандидата.
    ///
    /// Какой из них зависит от `--cf-balance`. Выключено, это домен, который только что ответил,
    /// поэтому пул наследует тот же порядок предпочтений, что и встроенный путь. Привязка пула к
    /// одному домену незаметно отменяет балансировку (примерно каждое второе соединение является
    /// попаданием в пул), поэтому вместо этого резервный домен открывается через следующий домен в
    /// ротации.
    ///
    /// `domain` — это то, что пул набирает как есть: собственное имя хоста Worker или для уровня
    /// прокси — расширенная запись `kws{N}`. Ротация содержит пустые зоны `--cf-domain`, поэтому
    /// выбор прокси-уровня из нее должен быть расширен так же, как это происходит при встроенном
    /// обходе: набран пустой, он попадает в вершину зоны, в которой нет записей, и каждый
    /// сбалансированный запасной элемент выходит из строя (# 161).
    ///
    /// `dst` имеет смысл только для [`CfTier::Worker`] — IP-адреса DC, на который открывается его
    /// туннель.
    fn cf_target(
        &self,
        tier: CfTier,
        dst: &str,
        domain: &str,
        rotation: &[String],
        counter: &AtomicUsize,
    ) -> CfTarget {
        let next = self
            .config
            .cf_balance
            .then(|| domain_order(rotation, balance_offset(rotation, true, counter)).next())
            .flatten();
        let domain = match (next, tier) {
            (Some(zone), CfTier::Proxy) => cf_record(self.dc, zone),
            (Some(worker), CfTier::Worker) => worker.to_string(),
            (None, _) => domain.to_string(),
        };

        CfTarget {
            tier,
            dc: self.dc,
            is_media: self.is_media,
            dst: dst.to_string(),
            domain,
            skip_tls_verify: self.config.skip_tls_verify,
            connect_timeout: self.timeouts.cf_connect,
            disable_tls: self.config.cf_disable_tls,
        }
    }

    /// Настроено ли что-либо кроме прямого пути WebSocket.
    fn has_fallback(&self) -> bool {
        !self.config.cf_worker_domains().is_empty()
            || !self.config.cf_domains.is_empty()
            || !self.config.mtproto_proxies.is_empty()
    }

    /// Попробуйте каждый настроенный туннель Cloudflare Worker в порядке `--cf-balance`. `force`
    /// включает время восстановления сбоя для каждого домена — последнее средство закрепленной
    /// лестницы, при котором пропуск приведет к разрыву соединения, а не к достижению следующей
    /// ступени. Лестница по умолчанию всегда проходит `false`.
    async fn cf_worker(&self, dst: &str, reason: &str, force: bool) -> Option<TgWsStream> {
        let worker_domains = self.config.cf_worker_domains();
        if worker_domains.is_empty() {
            return None;
        }

        // `--dc-ip` сообщает, какой адрес *этот хост* должен набрать; Рабочий звонит из сети
        // Cloudflare, где этот выбор не имеет никакого значения, а устаревшее переопределение
        // просто отправит туннель куда-то неработающим. Восходящий tg-ws-proxy также всегда
        // туннелирует на встроенный адрес DC.
        let dst = self.runtime.fallback_ip(self.dc).unwrap_or(dst);

        if let Some((ws, domain)) = self
            .pool
            .cf_get(CfTier::Worker, self.dc, self.is_media)
            .await
        {
            info!(
                "[{}] DC{}{} {} → CF Worker pool hit ({})",
                self.label, self.dc, self.media, reason, domain
            );

            return Some(ws);
        }

        let first_worker = balance_offset(
            worker_domains,
            self.config.cf_balance,
            &CF_WORKER_BALANCE_COUNTER,
        );

        for worker_domain in domain_order(worker_domains, first_worker) {
            if !force && CF_WORKER_FAIL.active(worker_domain) {
                debug!(
                    "[{}] DC{}{} CF Worker {} in cooldown, skipping",
                    self.label, self.dc, self.media, worker_domain
                );
                continue;
            }

            debug!(
                "[{}] DC{}{} {} → trying CF Worker {} for {}",
                self.label, self.dc, self.media, reason, worker_domain, dst
            );

            let ws = connect_cf_worker(
                worker_domain,
                dst,
                self.dc,
                self.is_media,
                self.config.skip_tls_verify,
                self.timeouts.cf_connect,
                self.runtime.outbound(),
                CfDialOpts {
                    cf_ips: self.runtime.cf_ips(),
                    disable_tls: self.config.cf_disable_tls,
                    fail_cooldown: self.timeouts.cf_fail_cooldown,
                },
                Some(&self.runtime.worker_quotas),
            )
            .await;

            match ws {
                Some(ws) => {
                    CF_WORKER_FAIL.clear(worker_domain);
                    info!(
                        "[{}] DC{}{} {} → CF Worker connected ({})",
                        self.label, self.dc, self.media, reason, worker_domain
                    );
                    // Этот работник отвечает, поэтому стоит оставить запасной туннель открытым для
                    // следующего подключения клиента — Telegram открывает новый для каждой передачи
                    // мультимедиа, и каждый отправляет рукопожатие Cloudflare *и* собственному
                    // соединению Cloudflare с DC.
                    self.pool.cf_prefetch(self.cf_target(
                        CfTier::Worker,
                        dst,
                        worker_domain,
                        worker_domains,
                        &CF_WORKER_BALANCE_COUNTER,
                    ));

                    return Some(ws);
                }
                None if self.runtime.worker_quotas.active(worker_domain) => continue,
                None => {
                    CF_WORKER_FAIL.set(worker_domain.to_string(), self.timeouts.cf_fail_cooldown);
                    warn!(
                        "[{}] DC{}{} CF Worker {} failed, cooldown {}s",
                        self.label,
                        self.dc,
                        self.media,
                        worker_domain,
                        self.timeouts.cf_fail_cooldown.as_secs()
                    );
                }
            }
        }

        None
    }

    async fn cf_proxy_tier(&self, reason: &str) -> Option<Upstream> {
        #[cfg(target_os = "linux")]
        let ranked = self
            .runtime
            .transparent
            .as_ref()
            .and_then(|health| health.domains(self.dc_idx, self.config));
        #[cfg(not(target_os = "linux"))]
        let ranked: Option<Arc<[String]>> = None;
        let domains = ranked.as_deref().unwrap_or(&self.config.cf_domains);
        if self.is_media
            && !self.config.no_h2
            && !self.config.cf_disable_tls
            && self.runtime.fallback_ip(self.dc).is_some()
        {
            let first = balance_offset(domains, self.config.cf_balance, &CF_BALANCE_COUNTER);
            let attempt = async {
                for zone in domain_order(domains, first) {
                    let host = cf_record(self.dc, zone);
                    match self
                        .runtime
                        .h2
                        .open(
                            &host,
                            self.runtime,
                            self.config.skip_tls_verify,
                            self.timeouts.cf_connect,
                        )
                        .await
                    {
                        Ok(lane) => {
                            info!(
                                "[{}] DC{} media → CF HTTP/2 ({})",
                                self.label, self.dc, host
                            );
                            return Some(Upstream::H2(lane));
                        }
                        Err(error) => debug!("CF HTTP/2 {}: {}", host, error),
                    }
                }
                None
            };
            if let Ok(Some(upstream)) =
                tokio::time::timeout(self.timeouts.cf_connect, attempt).await
            {
                return Some(upstream);
            }
        }
        self.cf_proxy(reason, domains, ranked.as_ref())
            .await
            .map(|ws| Upstream::Ws {
                ws,
                framing: WsFraming::Packets,
            })
    }

    /// Попробуйте настроенные прокси-домены Cloudflare в порядке `--cf-balance`.
    ///
    /// Намеренно не имеет времени восстановления для каждого контроллера домена, что соответствует
    /// восходящему `_cfproxy_fallback`, который повторяет попытки каждого настроенного домена при
    /// каждом отдельном соединении без памяти сбоев вообще. Время восстановления каждого
    /// контроллера домена (удалено) означало, что один нестабильный домен среди многих (например, с
    /// `--cf-balance`/`--default-domains`) блокировал *все* из них на весь период восстановления,
    /// вместо этого переводя каждое соединение в этом окне в запасной вариант фронтального/TCP.
    async fn cf_proxy(
        &self,
        reason: &str,
        domains: &[String],
        ranked: Option<&Arc<[String]>>,
    ) -> Option<TgWsStream> {
        if domains.is_empty() {
            return None;
        }

        let first_domain = balance_offset(domains, self.config.cf_balance, &CF_BALANCE_COUNTER);

        if let Some((ws, domain)) = self
            .pool
            .cf_get_for_order(
                CfTier::Proxy,
                self.dc,
                self.is_media,
                self.config.interception_port().is_some().then_some(domains),
            )
            .await
        {
            info!(
                "[{}] DC{}{} {} → CF proxy pool hit ({})",
                self.label, self.dc, self.media, reason, domain
            );

            return Some(ws);
        }

        debug!(
            "[{}] DC{}{} {} → trying CF proxy via {:?}",
            self.label, self.dc, self.media, reason, domains
        );

        let (ws, domain, _all_redirects) = connect_cf_ws_for_dc_with_outbound_ordered(
            self.dc,
            domains,
            self.is_media,
            self.config.skip_tls_verify,
            self.timeouts.cf_connect,
            self.runtime.outbound(),
            first_domain,
            CfDialOpts {
                cf_ips: self.runtime.cf_ips(),
                disable_tls: self.config.cf_disable_tls,
                fail_cooldown: self.timeouts.cf_fail_cooldown,
            },
            self.config.cf_http_fallback,
        )
        .await;

        if ws.is_some() {
            info!(
                "[{}] DC{}{} {} → CF proxy connected",
                self.label, self.dc, self.media, reason
            );
            if let Some(domain) = domain {
                let order = self
                    .config
                    .transparent
                    .then(|| ranked.cloned().unwrap_or_else(|| Arc::from(domains)));
                self.pool.cf_prefetch_for_order(
                    self.cf_target(CfTier::Proxy, "", &domain, domains, &CF_BALANCE_COUNTER),
                    order,
                );
            }
        } else {
            warn!(
                "[{}] DC{}{} CF proxy failed (all configured domains)",
                self.label, self.dc, self.media
            );
        }

        ws
    }

    /// Попробуйте каждый настроенный вышестоящий прокси-сервер MTProto по порядку.
    ///
    /// Закрепленное последнее средство повторяет попытку охлаждения прокси-серверов после сбоя
    /// каждого готового прокси-сервера.
    async fn upstream_proxies(&self, reason: &str, force: bool) -> Option<UpstreamConnection> {
        let mut cooling = Vec::new();
        for upstream in &self.config.mtproto_proxies {
            let key = upstream_key(&upstream.host, upstream.port);
            if UPSTREAM_FAIL.active(key.as_str()) {
                if force {
                    cooling.push((upstream, key));
                } else {
                    debug!("[{}] upstream {} in cooldown, skipping", self.label, key);
                }
                continue;
            }
            if let Some(conn) = self.dial_upstream_proxy(upstream, key, reason).await {
                return Some(conn);
            }
        }
        for (upstream, key) in cooling {
            if let Some(conn) = self.dial_upstream_proxy(upstream, key, reason).await {
                return Some(conn);
            }
        }
        None
    }

    async fn dial_upstream_proxy(
        &self,
        upstream: &MtProtoProxy,
        key: String,
        reason: &str,
    ) -> Option<UpstreamConnection> {
        let conn = connect_mtproto_upstream(
            upstream,
            self.dc_idx,
            self.proto,
            self.timeouts.upstream_connect,
            self.runtime.outbound(),
        )
        .await;
        if let Some(conn) = &conn {
            UPSTREAM_FAIL.clear(key.as_str());
            info!(
                "[{}] DC{}{} {} → upstream {} MTProto {}",
                self.label,
                self.dc,
                self.media,
                reason,
                if conn.faketls { "FakeTLS" } else { "plain" },
                key
            );
        } else {
            warn!(
                "[{}] upstream {} failed, cooldown {}s",
                self.label,
                key,
                self.timeouts.upstream_fail_cooldown.as_secs()
            );
            UPSTREAM_FAIL.set(key, self.timeouts.upstream_fail_cooldown);
        }
        conn
    }

    /// Откройте новый прямой WebSocket к `target_ip`, который всегда открыт, когда установлен
    /// `--fronting-domain`, и применяет время восстановления для каждого DC в случае сбоя.
    async fn direct_ws(&self, target_ip: &str) -> Option<TgWsStream> {
        // `--fronting-domain` означает, что самый первый ClientHello имеет переднюю часть SNI.
        // Реактивный переключатель «фронт только после тайм-аута прямого SNI» сначала отправляет
        // настоящий `telegram.org` SNI, какие сети, которые RST он видит, никогда не пропускают
        // (#111) — так что здесь нечего решать: фронт при настройке, в противном случае — нет.
        let fronting = self.runtime.fronting_domain();

        // DC внутри своего собственного времени восстановления проверяется на гораздо более
        // коротких тактовых частотах, поэтому тайм-аут говорит гораздо меньше об адресе, чем полный
        // бюджет — см. `cool_down_ip`.
        let probing = WS_FAIL.active(&(self.dc, self.is_media));
        let attempt = self.connect_ws(target_ip, fronting).await;

        if let Some(ws) = attempt.ws {
            WS_FAIL.clear(&(self.dc, self.is_media));
            IP_FAIL.clear(target_ip);
            match fronting {
                Some(domain) => info!(
                    "[{}] DC{}{} → WS connected via {} (fronted SNI {})",
                    self.label, self.dc, self.media, target_ip, domain
                ),
                None => info!(
                    "[{}] DC{}{} → WS connected via {}",
                    self.label, self.dc, self.media, target_ip
                ),
            }

            return Some(ws);
        }

        self.cool_down_ws(attempt.all_redirects);

        // Только соединение TCP, у которого истекло время, говорит, что сам адрес недоступен.
        // Перенаправление, отказ или остановившееся рукопожатие — все это исходило от хоста,
        // которого очень много, и исключать его из ротации на час на этом основании было бы
        // неправильно.
        if attempt.connect_timed_out && !probing {
            self.cool_down_ip(target_ip);
        }

        None
    }

    async fn connect_ws(&self, target_ip: &str, sni_override: Option<&str>) -> WsAttempt {
        // DC, все еще находящийся в состоянии восстановления отказа, проверяется с гораздо более
        // коротким тайм-аутом, поэтому обреченная попытка не задерживает цепочку отката.
        let timeout = if WS_FAIL.active(&(self.dc, self.is_media)) {
            self.timeouts.ws_fail_probe
        } else {
            self.timeouts.ws_connect
        };

        connect_ws_for_dc_with_outbound(
            target_ip,
            self.runtime.websocket_dc(self.dc),
            self.is_media,
            self.config.skip_tls_verify,
            timeout,
            self.runtime.outbound(),
            sni_override,
        )
        .await
    }

    /// Откажитесь от пути WebSocket этого контроллера домена после неудачной попытки.
    ///
    /// Время восстановления, а не постоянный черный список, поэтому прокси восстанавливается
    /// автоматически, если WS снова становится доступным (например, после изменения сети или
    /// изменения политики перенаправления на стороне Telegram).
    fn cool_down_ws(&self, all_redirects: bool) {
        let cooldown = if all_redirects {
            self.timeouts.ws_redirect_cooldown
        } else {
            self.timeouts.ws_fail_cooldown
        };
        WS_FAIL.set((self.dc, self.is_media), cooldown);

        if all_redirects {
            warn!(
                "[{}] DC{}{} WS cooldown {}s (all domains returned redirect)",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        } else {
            info!(
                "[{}] DC{}{} WS cooldown {}s",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        }
    }

    /// Отойдите от целевого IP-адреса, время ожидания соединения TCP которого истекло, оставив
    /// [`IpProbe`] решать, когда оно вернется.
    ///
    /// Записывается даже без настроенного резервного уровня, где ничто не будет пропускать адрес:
    /// пул считывает тот же кулдаун, чтобы прекратить предварительное подключение к дыре, что стоит
    /// сделать в любом случае. [`select_upstream`] — это место, где принимается решение о пропуске
    /// — та часть, которая действительно требует отката.
    fn cool_down_ip(&self, target_ip: &str) {
        IpProbe {
            runtime: Arc::clone(self.runtime),
            ip: target_ip.to_string(),
            dc: self.dc,
            is_media: self.is_media,
            skip_tls_verify: self.config.skip_tls_verify,
            connect_timeout: self.timeouts.ws_connect,
            cooldown: self.timeouts.ip_fail_cooldown,
        }
        .arm();
        info!(
            "[{}] DC{}{} TCP to {} timed out, cooldown {}s",
            self.label,
            self.dc,
            self.media,
            target_ip,
            self.timeouts.ip_fail_cooldown.as_secs()
        );
    }

    /// Необработанный TCP к DC, как только каждый туннелированный уровень отключен.
    ///
    /// Предпочитает встроенный адрес DC вместо переопределения `--dc-ip`: он достигается только
    /// после того, как это переопределение не удалось, а на путях, которые добираются сюда, это
    /// произошло из-за тайм-аута - единственного сигнала, который говорит, что сам адрес
    /// недоступен.
    fn tcp_last_resort(&self, target_ip: &str, reason: &str) -> Option<Upstream> {
        let dst = self.runtime.fallback_ip(self.dc).unwrap_or(target_ip);

        self.tcp_fallback(dst, reason)
    }

    fn tcp_fallback(&self, dst: &str, reason: &str) -> Option<Upstream> {
        #[cfg(target_os = "linux")]
        if let Some((destination, already_tried)) = self.intercepted_tcp {
            if already_tried {
                return None;
            }
            info!(
                "[{}] DC{}{} {} → transparent TCP {}",
                self.label, self.dc, self.media, reason, destination
            );
            return Some(Upstream::TransparentTcp(destination));
        }
        info!(
            "[{}] DC{}{} {} → TCP fallback {}:443",
            self.label, self.dc, self.media, reason, dst
        );

        Some(Upstream::Tcp(dst.to_string()))
    }
}

// ─── WebSocket мост ──────────────────────────────────────────────────────

/// Двунаправленный мост с повторным шифрованием между клиентом (TCP) и
/// Телеграмма (WebSocket).
///
/// ```text
/// клиент    →  clt_dec  →  split + tg_enc  →  кадры WebSocket  →  Telegram
/// Telegram  →  WS-кадр  →  tg_dec  →  открытый текст  →  clt_enc  →  TCP клиента
/// ```
struct WsBridgeParams {
    label: SocketAddr,
    ws: TgWsStream,
    framing: WsFraming,
    relay_init: [u8; 64],
    // Туннель REDIRECT Worker передаёт исходный обфусцированный поток.
    ciphers: Option<BridgeCiphers>,
    proto: ProtoTag,
    dc: u32,
    is_media: bool,
    observer: Option<Arc<dyn WsObserver>>,
}

// Задачу выгрузки запускаем до сборки future загрузки, чтобы он не резервировал
// место под шифры выгрузки и неразделённый WebSocket. Guard отмены должен
// владеть задачей ещё до первого опроса моста.
fn bridge_ws(
    reader: ClientReader,
    writer: ClientWriter,
    params: WsBridgeParams,
) -> impl Future<Output = ()> {
    let WsBridgeParams {
        label,
        ws,
        framing,
        relay_init,
        ciphers,
        proto,
        dc,
        is_media,
        observer,
    } = params;
    if ciphers.is_some()
        && let Some(observer) = &observer
    {
        observer.start(proto, None);
    }

    let (mut upload_ciphers, mut download_ciphers) = match ciphers {
        Some(c) => (Some((c.clt_dec, c.tg_enc)), Some((c.tg_dec, c.clt_enc))),
        None => (None, None),
    };
    let mut splitter = (framing == WsFraming::Packets).then(|| MsgSplitter::new(proto));

    // Разделяем WebSocket на приёмник (отправка) и источник (чтение).
    let (mut ws_sink, mut ws_source) = ws.split();

    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));

    let upload = AbortOnDrop(tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));
        let observer = observer.clone();
        async move {
            // Держим все операции отправки в этом направлении, чтобы выгрузку и
            // загрузку можно было опрашивать независимо в `join_bridge`.
            if let Err(e) = ws_sink
                .send(Message::Binary(relay_init.to_vec().into()))
                .await
            {
                if let (Some(observer), tungstenite::Error::Io(error)) = (&observer, &e) {
                    observer.socket_error(error);
                }
                warn!(%label, %e, "failed to send relay init");
                return BridgeEnd::UpstreamSendError;
            }

            let mut reader = reader;
            let mut buf = reader.relay_buffer();

            loop {
                let n = match reader.read_relay(&mut buf).await {
                    Ok(0) => break,
                    Err(error) => {
                        if let Some(observer) = &observer {
                            observer.socket_error(&error);
                        }
                        return BridgeEnd::ClientReadError;
                    }
                    Ok(n) => n,
                };
                let chunk = &mut buf[..n];

                match (&mut upload_ciphers, &mut splitter) {
                    // Режем на пакеты MTProto и отправляем отдельными кадрами WS.
                    (Some((client, upstream)), Some(splitter)) => {
                        client.apply_keystream(chunk);
                        for packet in splitter.packets(chunk, upstream) {
                            let sent = packet.len();
                            if let Some(observer) = &observer {
                                observer.upload(sent);
                            }
                            if let Err(error) = ws_sink.send(Message::Binary(packet.into())).await {
                                if let (Some(observer), tungstenite::Error::Io(error)) =
                                    (&observer, &error)
                                {
                                    observer.socket_error(error);
                                }
                                return BridgeEnd::UpstreamSendError;
                            }
                            if let Some(observer) = &observer {
                                observer.sent(sent);
                            }
                            bytes.add(sent);
                        }
                    }
                    // Туннель: пересылаем прочитанное одним кадром. Чтение клиента
                    // ограничено `CLIENT_READ_BUF_SIZE`, это намного меньше лимита
                    // Cloudflare в 1 МиБ, поэтому нарезка не нужна — как и
                    // промежуточный `Vec` из частей.
                    (Some((client, upstream)), None) => {
                        client.apply_keystream(chunk);
                        upstream.apply_keystream(chunk);
                        let sent = n;
                        if let Some(observer) = &observer {
                            observer.upload(sent);
                        }
                        if let Err(error) =
                            ws_sink.send(Message::Binary(chunk.to_vec().into())).await
                        {
                            if let (Some(observer), tungstenite::Error::Io(error)) =
                                (&observer, &error)
                            {
                                observer.socket_error(error);
                            }
                            return BridgeEnd::UpstreamSendError;
                        }
                        if let Some(observer) = &observer {
                            observer.sent(sent);
                        }
                        bytes.add(sent);
                    }
                    (None, _) => {
                        let sent = n;
                        if let Some(observer) = &observer {
                            observer.upload(sent);
                        }
                        if let Err(error) =
                            ws_sink.send(Message::Binary(chunk.to_vec().into())).await
                        {
                            if let (Some(observer), tungstenite::Error::Io(error)) =
                                (&observer, &error)
                            {
                                observer.socket_error(error);
                            }
                            return BridgeEnd::UpstreamSendError;
                        }
                        if let Some(observer) = &observer {
                            observer.sent(sent);
                        }
                        bytes.add(sent);
                    }
                }

                if n == buf.len() && n < CLIENT_READ_BUF_SIZE {
                    buf.resize(CLIENT_READ_BUF_SIZE, 0);
                }
            }

            // Сбрасываем недособранный последний пакет.
            for packet in splitter.iter_mut().flat_map(MsgSplitter::flush) {
                let sent = packet.len();
                if let Err(error) = ws_sink.send(Message::Binary(packet.into())).await {
                    if let (Some(observer), tungstenite::Error::Io(error)) = (&observer, &error) {
                        observer.socket_error(error);
                    }
                    return BridgeEnd::UpstreamSendError;
                }
                if let Some(observer) = &observer {
                    observer.sent(sent);
                }
                bytes.add(sent);
            }

            // Закрываем WS-приёмник, чтобы Telegram знал о завершении, а
            // направление загрузки (ws_source) получило кадр Close и завершилось,
            // не ожидая бесконечно.
            let _ = ws_sink.close().await;
            BridgeEnd::ClientClosed
        }
    }));

    async move {
        let mut bytes_down = 0u64;
        let mut writer = writer;
        let stalled_observer = observer.clone();
        let stalled = async move {
            match stalled_observer {
                Some(observer) => observer.wait_for_stall().await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(stalled);
        let download = async {
            loop {
                // Используем половину-источник разделённого WS-потока.
                let message = tokio::select! {
                    message = ws_source.next() => message,
                    _ = &mut stalled => return BridgeEnd::Stalled,
                };
                let mut data = match message {
                    Some(Ok(Message::Binary(b))) => b.to_vec(),
                    Some(Ok(Message::Text(t))) => t.as_str().as_bytes().to_vec(),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(frame))) => {
                        use tungstenite::protocol::frame::coding::CloseCode;
                        if let (Some(observer), Some(frame)) = (&observer, &frame) {
                            observer.close_code(frame.code.into());
                        }
                        return if frame
                            .is_none_or(|f| matches!(f.code, CloseCode::Normal | CloseCode::Away))
                        {
                            BridgeEnd::UpstreamClosed
                        } else {
                            BridgeEnd::UpstreamReadError
                        };
                    }
                    Some(Err(tungstenite::Error::Io(error))) => {
                        if let Some(observer) = &observer {
                            observer.socket_error(&error);
                        }
                        return BridgeEnd::UpstreamReadError;
                    }
                    None
                    | Some(Err(tungstenite::Error::Protocol(
                        tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
                    ))) => return BridgeEnd::UpstreamEof,
                    _ => return BridgeEnd::UpstreamReadError,
                };

                // Расшифровываем от Telegram, затем шифруем для клиента.
                if let Some((upstream, _)) = &mut download_ciphers {
                    upstream.apply_keystream(&mut data);
                }
                if let Some(observer) = &observer {
                    observer.download(&data);
                }
                if let Some((_, client)) = &mut download_ciphers {
                    client.apply_keystream(&mut data);
                }

                let write = writer.write_all(&data);
                tokio::pin!(write);
                let result = match futures_util::poll!(&mut write) {
                    std::task::Poll::Ready(result) => result,
                    std::task::Poll::Pending => {
                        let result = write.await;
                        if result.is_ok()
                            && let Some(observer) = &observer
                        {
                            observer.client_write_resumed();
                        }
                        result
                    }
                };
                if let Err(error) = result {
                    if let Some(observer) = &observer {
                        observer.socket_error(&error);
                    }
                    return BridgeEnd::ClientWriteError;
                }

                bytes_down += data.len() as u64;
            }
        };

        let reason = join_bridge(upload, download).await;
        if let Some(observer) = observer {
            observer.finished(reason);
        }
        let bytes_up = *bytes_up.lock().unwrap();

        log_session_closed(
            label, dc, is_media, "WS", reason, bytes_up, bytes_down, start,
        );
    }
}

// ─── Переоткрываемый туннель Cloudflare Worker ───────────────────────────────

/// Границы транспортных пакетов MTProto в расшифрованном потоке.
///
/// Для Worker-туннеля нельзя разрезать соединение посреди пакета: новый
/// WSS-сеанс должен начинаться с целого пакета. Трекер запоминает длину
/// текущего пакета по первым байтам заголовка, не копируя полезные данные.
#[derive(Clone, Debug)]
struct TunnelPacketTracker {
    proto: ProtoTag,
    header: [u8; 4],
    header_len: usize,
    packet_remaining: usize,
    disabled: bool,
}

impl TunnelPacketTracker {
    fn new(proto: ProtoTag) -> Self {
        Self {
            proto,
            header: [0; 4],
            header_len: 0,
            packet_remaining: 0,
            disabled: false,
        }
    }

    /// Можно ли вообще искать границы пакетов (нулевой пакет выключает разбор).
    fn can_reconnect(&self) -> bool {
        !self.disabled
    }

    /// Поток находится ровно на границе пакета MTProto.
    fn at_boundary(&self) -> bool {
        !self.disabled && self.header_len == 0 && self.packet_remaining == 0
    }

    fn required_header_len(&self) -> usize {
        match self.proto {
            ProtoTag::Abridged
                if self.header_len == 0 || !matches!(self.header[0], 0x7f | 0xff) =>
            {
                1
            }
            ProtoTag::Abridged | ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => 4,
        }
    }

    fn parsed_packet_len(&self) -> Option<usize> {
        match self.proto {
            ProtoTag::Abridged => {
                let extended = matches!(self.header[0], 0x7f | 0xff);
                let header_len = if extended { 4 } else { 1 };
                if self.header_len < header_len {
                    return None;
                }
                let words = if extended {
                    u32::from_le_bytes([self.header[1], self.header[2], self.header[3], 0]) as usize
                } else {
                    (self.header[0] & 0x7f) as usize
                };
                let payload_len = words.checked_mul(4)?;
                if payload_len == 0 {
                    Some(0)
                } else {
                    Some(payload_len.checked_add(header_len).unwrap_or(0))
                }
            }
            ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => {
                if self.header_len < 4 {
                    return None;
                }
                let payload_len = (u32::from_le_bytes(self.header) & 0x7fff_ffff) as usize;
                if payload_len == 0 {
                    Some(0)
                } else {
                    Some(payload_len.checked_add(4).unwrap_or(0))
                }
            }
        }
    }

    /// Дочитать заголовок пакета. Возвращает полную длину пакета и длину
    /// заголовка; `None`, если в `data` пока не хватает байт заголовка.
    ///
    /// У Abridged с расширенным заголовком первый байт `0x7f`/`0xff` лишь
    /// сообщает, что дальше идут ещё три байта длины, поэтому дочитываем их
    /// в том же вызове, не теряя границу пакета.
    fn read_header(&mut self, data: &[u8], i: &mut usize) -> Option<(usize, usize)> {
        loop {
            let required = self.required_header_len();
            if self.header_len < required {
                let take = (required - self.header_len).min(data.len() - *i);
                if take == 0 {
                    return None;
                }
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&data[*i..*i + take]);
                self.header_len += take;
                *i += take;
            }
            if self.header_len < required {
                return None;
            }
            if let Some(total) = self.parsed_packet_len() {
                let header_bytes = self.header_len;
                self.header_len = 0;
                return Some((total, header_bytes));
            }
        }
    }

    /// Пройти весь фрагмент и вернуть смещение после последнего целого пакета.
    fn scan_all(&mut self, data: &[u8]) -> (usize, usize) {
        if self.disabled {
            return (0, 0);
        }
        let mut i = 0usize;
        let mut last = 0usize;
        let mut completed = 0usize;
        while i < data.len() {
            if self.packet_remaining > 0 {
                let take = self.packet_remaining.min(data.len() - i);
                self.packet_remaining -= take;
                i += take;
                if self.packet_remaining == 0 {
                    completed += 1;
                    last = i;
                }
                continue;
            }
            let Some((total, header_bytes)) = self.read_header(data, &mut i) else {
                break;
            };
            if total == 0 {
                completed += 1;
                last = i;
                self.disabled = true;
                break;
            }
            let payload = total.saturating_sub(header_bytes);
            if payload == 0 {
                completed += 1;
                last = i;
            } else {
                self.packet_remaining = payload;
            }
        }
        (last, completed)
    }

    /// Найти первую границу пакета не раньше `min_offset` внутри фрагмента.
    ///
    /// Если границы нет, трекер поглощает весь фрагмент и возвращает `None`.
    fn scan_to_boundary(&mut self, data: &[u8], min_offset: usize) -> Option<usize> {
        if self.disabled || data.is_empty() {
            return None;
        }
        let mut i = 0usize;
        while i < data.len() {
            if self.packet_remaining > 0 {
                let take = self.packet_remaining.min(data.len() - i);
                self.packet_remaining -= take;
                i += take;
                if self.packet_remaining == 0 && i >= min_offset {
                    return Some(i);
                }
                continue;
            }
            let Some((total, header_bytes)) = self.read_header(data, &mut i) else {
                break;
            };
            if total == 0 {
                self.disabled = true;
                return (i >= min_offset).then_some(i);
            }
            let payload = total.saturating_sub(header_bytes);
            if payload == 0 {
                if i >= min_offset {
                    return Some(i);
                }
            } else {
                self.packet_remaining = payload;
            }
        }
        None
    }
}

struct TunnelUploadState {
    reader: ClientReader,
    clt_dec: AesCtr256,
    tracker: TunnelPacketTracker,
    /// Расшифрованные байты после точки разрыва, ещё не отправленные в Telegram.
    pending_plain: Vec<u8>,
}

struct TunnelDownloadState {
    writer: ClientWriter,
    clt_enc: AesCtr256,
    tracker: TunnelPacketTracker,
    /// Расшифрованные байты Telegram после точки разрыва для клиента.
    pending_plain: Vec<u8>,
}

enum TunnelUploadOutcome {
    Reconnect(TunnelUploadState),
    Done(BridgeEnd),
}

enum TunnelDownloadOutcome {
    Reconnect(TunnelDownloadState),
    Done(BridgeEnd),
}

struct ReconnectingTunnelParams {
    label: SocketAddr,
    reader: ClientReader,
    writer: ClientWriter,
    router: Arc<dyn crate::router::RouterPolicy>,
    request: RouteRequest,
    clt_dec: AesCtr256,
    clt_enc: AesCtr256,
    proto: ProtoTag,
    dc: u32,
    dc_idx: i16,
    is_media: bool,
    chunk_bytes: usize,
    ws: TgWsStream,
    observer: Arc<dyn WsObserver>,
}

async fn tunnel_send(
    ws_sink: &mut futures_util::stream::SplitSink<TgWsStream, Message>,
    tg_enc: &mut AesCtr256,
    chunk: &mut [u8],
    observer: &Arc<dyn WsObserver>,
    bytes_up: &Arc<StdMutex<u64>>,
) -> Result<(), BridgeEnd> {
    if chunk.is_empty() {
        return Ok(());
    }
    tg_enc.apply_keystream(chunk);
    let sent = chunk.len();
    observer.upload(sent);
    if let Err(error) = ws_sink.send(Message::Binary(chunk.to_vec().into())).await {
        if let tungstenite::Error::Io(error) = &error {
            observer.socket_error(error);
        }
        return Err(BridgeEnd::UpstreamSendError);
    }
    observer.sent(sent);
    *bytes_up.lock().unwrap() += sent as u64;
    Ok(())
}

async fn run_tunnel_upload(
    mut upload: TunnelUploadState,
    relay_init: [u8; 64],
    mut tg_enc: AesCtr256,
    mut ws_sink: futures_util::stream::SplitSink<TgWsStream, Message>,
    observer: Arc<dyn WsObserver>,
    mut reconnect_rx: tokio::sync::watch::Receiver<bool>,
    bytes_up: Arc<StdMutex<u64>>,
) -> TunnelUploadOutcome {
    if let Err(error) = ws_sink
        .send(Message::Binary(relay_init.to_vec().into()))
        .await
    {
        if let tungstenite::Error::Io(error) = &error {
            observer.socket_error(error);
        }
        warn!("не удалось отправить relay init для Worker-туннеля: {error}");
        return TunnelUploadOutcome::Done(BridgeEnd::UpstreamSendError);
    }
    if !upload.pending_plain.is_empty() {
        let mut chunk = std::mem::take(&mut upload.pending_plain);
        if let Err(reason) =
            tunnel_send(&mut ws_sink, &mut tg_enc, &mut chunk, &observer, &bytes_up).await
        {
            return TunnelUploadOutcome::Done(reason);
        }
    }
    let mut buf = upload.reader.relay_buffer();
    loop {
        let requested = *reconnect_rx.borrow();
        if requested && upload.tracker.at_boundary() {
            return TunnelUploadOutcome::Reconnect(upload);
        }
        let n = if requested {
            match upload.reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = ws_sink.close().await;
                    return TunnelUploadOutcome::Done(BridgeEnd::ClientClosed);
                }
                Ok(n) => n,
                Err(error) => {
                    observer.socket_error(&error);
                    return TunnelUploadOutcome::Done(BridgeEnd::ClientReadError);
                }
            }
        } else {
            tokio::select! {
                result = upload.reader.read(&mut buf) => match result {
                    Ok(n) => n,
                    Err(error) => {
                        observer.socket_error(&error);
                        return TunnelUploadOutcome::Done(BridgeEnd::ClientReadError);
                    }
                },
                changed = reconnect_rx.changed() => {
                    if changed.is_ok() {
                        continue;
                    }
                    return TunnelUploadOutcome::Done(BridgeEnd::ClientClosed);
                }
            }
        };
        if n == 0 {
            let _ = ws_sink.close().await;
            return TunnelUploadOutcome::Done(BridgeEnd::ClientClosed);
        }
        let chunk = &mut buf[..n];
        upload.clt_dec.apply_keystream(chunk);
        let requested_now = requested || *reconnect_rx.borrow();
        if requested_now && upload.tracker.can_reconnect() {
            if let Some(end) = upload.tracker.scan_to_boundary(chunk, 0) {
                if let Err(reason) = tunnel_send(
                    &mut ws_sink,
                    &mut tg_enc,
                    &mut chunk[..end],
                    &observer,
                    &bytes_up,
                )
                .await
                {
                    return TunnelUploadOutcome::Done(reason);
                }
                if end < n {
                    upload.tracker.scan_all(&chunk[end..]);
                    upload.pending_plain = chunk[end..].to_vec();
                }
                return TunnelUploadOutcome::Reconnect(upload);
            }
            // Границы в этом фрагменте нет: он уже учтён трекером как
            // продолжение текущего пакета, отправляем его целиком.
            if let Err(reason) =
                tunnel_send(&mut ws_sink, &mut tg_enc, chunk, &observer, &bytes_up).await
            {
                return TunnelUploadOutcome::Done(reason);
            }
            continue;
        }
        upload.tracker.scan_all(chunk);
        if let Err(reason) =
            tunnel_send(&mut ws_sink, &mut tg_enc, chunk, &observer, &bytes_up).await
        {
            return TunnelUploadOutcome::Done(reason);
        }
    }
}

async fn run_tunnel_download(
    mut download: TunnelDownloadState,
    mut tg_dec: AesCtr256,
    mut ws_source: futures_util::stream::SplitStream<TgWsStream>,
    chunk_bytes: usize,
    reconnect_tx: tokio::sync::watch::Sender<bool>,
    observer: Arc<dyn WsObserver>,
    bytes_down: Arc<StdMutex<u64>>,
) -> TunnelDownloadOutcome {
    if !download.pending_plain.is_empty() {
        let mut chunk = std::mem::take(&mut download.pending_plain);
        observer.download(&chunk);
        download.clt_enc.apply_keystream(&mut chunk);
        if let Err(error) = download.writer.write_all(&chunk).await {
            observer.socket_error(&error);
            return TunnelDownloadOutcome::Done(BridgeEnd::ClientWriteError);
        }
        *bytes_down.lock().unwrap() += chunk.len() as u64;
    }
    let stalled_observer = Arc::clone(&observer);
    let stalled = async move { stalled_observer.wait_for_stall().await };
    tokio::pin!(stalled);
    let mut bytes_since_connect = 0usize;
    loop {
        let message = tokio::select! {
            message = ws_source.next() => message,
            _ = &mut stalled => return TunnelDownloadOutcome::Done(BridgeEnd::Stalled),
        };
        let mut data = match message {
            Some(Ok(Message::Binary(b))) => b.to_vec(),
            Some(Ok(Message::Text(t))) => t.as_str().as_bytes().to_vec(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Close(frame))) => {
                use tungstenite::protocol::frame::coding::CloseCode;
                if let Some(frame) = &frame {
                    observer.close_code(frame.code.into());
                }
                return TunnelDownloadOutcome::Done(
                    if frame.is_none_or(|f| matches!(f.code, CloseCode::Normal | CloseCode::Away)) {
                        BridgeEnd::UpstreamClosed
                    } else {
                        BridgeEnd::UpstreamReadError
                    },
                );
            }
            Some(Err(tungstenite::Error::Io(error))) => {
                observer.socket_error(&error);
                return TunnelDownloadOutcome::Done(BridgeEnd::UpstreamReadError);
            }
            None
            | Some(Err(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            ))) => return TunnelDownloadOutcome::Done(BridgeEnd::UpstreamEof),
            _ => return TunnelDownloadOutcome::Done(BridgeEnd::UpstreamReadError),
        };
        if data.is_empty() {
            continue;
        }
        tg_dec.apply_keystream(&mut data);
        if chunk_bytes > 0 && download.tracker.can_reconnect() {
            let needed = chunk_bytes.saturating_sub(bytes_since_connect);
            if let Some(end) = download.tracker.scan_to_boundary(&data, needed) {
                observer.download(&data[..end]);
                let mut part = data[..end].to_vec();
                download.clt_enc.apply_keystream(&mut part);
                if let Err(error) = download.writer.write_all(&part).await {
                    observer.socket_error(&error);
                    return TunnelDownloadOutcome::Done(BridgeEnd::ClientWriteError);
                }
                *bytes_down.lock().unwrap() += part.len() as u64;
                if end < data.len() {
                    download.tracker.scan_all(&data[end..]);
                    download.pending_plain = data[end..].to_vec();
                }
                reconnect_tx.send_replace(true);
                return TunnelDownloadOutcome::Reconnect(download);
            }
            bytes_since_connect = bytes_since_connect.saturating_add(data.len());
        }
        observer.download(&data);
        download.clt_enc.apply_keystream(&mut data);
        if let Err(error) = download.writer.write_all(&data).await {
            observer.socket_error(&error);
            return TunnelDownloadOutcome::Done(BridgeEnd::ClientWriteError);
        }
        *bytes_down.lock().unwrap() += data.len() as u64;
    }
}

async fn bridge_reconnecting_tunnel(params: ReconnectingTunnelParams) {
    let ReconnectingTunnelParams {
        label,
        reader,
        writer,
        router,
        request,
        clt_dec,
        clt_enc,
        proto,
        dc,
        dc_idx,
        is_media,
        chunk_bytes,
        ws,
        observer,
    } = params;
    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));
    let bytes_down = Arc::new(StdMutex::new(0));
    let mut upload = Some(TunnelUploadState {
        reader,
        clt_dec,
        tracker: TunnelPacketTracker::new(proto),
        pending_plain: Vec::new(),
    });
    let mut download = Some(TunnelDownloadState {
        writer,
        clt_enc,
        tracker: TunnelPacketTracker::new(proto),
        pending_plain: Vec::new(),
    });
    let mut current_ws = ws;
    let mut reconnects = 0usize;
    let reason = loop {
        observer.start(proto, None);
        let relay_init = generate_relay_init(proto, dc_idx);
        let (tg_enc, tg_dec) = build_raw_ciphers(&relay_init);
        let (reconnect_tx, reconnect_rx) = tokio::sync::watch::channel(false);
        let (ws_sink, ws_source) = current_ws.split();
        let upload_state = upload.take().expect("состояние выгрузки перед сегментом");
        let download_state = download.take().expect("состояние загрузки перед сегментом");
        let mut upload_task = AbortOnDrop(tokio::spawn(run_tunnel_upload(
            upload_state,
            relay_init,
            tg_enc,
            ws_sink,
            Arc::clone(&observer),
            reconnect_rx,
            Arc::clone(&bytes_up),
        )));
        let mut download_task = AbortOnDrop(tokio::spawn(run_tunnel_download(
            download_state,
            tg_dec,
            ws_source,
            chunk_bytes,
            reconnect_tx,
            Arc::clone(&observer),
            Arc::clone(&bytes_down),
        )));
        enum First {
            Upload(Result<TunnelUploadOutcome, tokio::task::JoinError>),
            Download(Result<TunnelDownloadOutcome, tokio::task::JoinError>),
        }
        let first = tokio::select! {
            result = &mut upload_task.0 => First::Upload(result),
            result = &mut download_task.0 => First::Download(result),
        };
        match first {
            First::Upload(Ok(TunnelUploadOutcome::Done(reason))) => {
                download_task.0.abort();
                let _ = (&mut download_task.0).await;
                break reason;
            }
            First::Download(Ok(TunnelDownloadOutcome::Done(reason))) => {
                upload_task.0.abort();
                let _ = (&mut upload_task.0).await;
                break reason;
            }
            First::Upload(Err(_)) => {
                download_task.0.abort();
                let _ = (&mut download_task.0).await;
                break BridgeEnd::TaskFailed;
            }
            First::Download(Err(_)) => {
                upload_task.0.abort();
                let _ = (&mut upload_task.0).await;
                break BridgeEnd::TaskFailed;
            }
            First::Upload(Ok(TunnelUploadOutcome::Reconnect(up_state))) => {
                match (&mut download_task.0).await {
                    Ok(TunnelDownloadOutcome::Reconnect(down_state)) => {
                        upload = Some(up_state);
                        download = Some(down_state);
                    }
                    Ok(TunnelDownloadOutcome::Done(reason)) => break reason,
                    Err(_) => break BridgeEnd::TaskFailed,
                }
            }
            First::Download(Ok(TunnelDownloadOutcome::Reconnect(down_state))) => {
                match (&mut upload_task.0).await {
                    Ok(TunnelUploadOutcome::Reconnect(up_state)) => {
                        upload = Some(up_state);
                        download = Some(down_state);
                    }
                    Ok(TunnelUploadOutcome::Done(reason)) => break reason,
                    Err(_) => break BridgeEnd::TaskFailed,
                }
            }
        }
        match router.reconnect_ws(request).await {
            Some(next_ws) => {
                current_ws = next_ws;
                reconnects += 1;
            }
            None => break BridgeEnd::ReconnectUnavailable,
        }
    };
    observer.finished(reason);
    let bytes_up = *bytes_up.lock().unwrap();
    let bytes_down = *bytes_down.lock().unwrap();
    log_session_closed(
        label,
        dc,
        is_media,
        if reconnects == 0 {
            "WS Worker"
        } else {
            "WS Worker (переоткрытие)"
        },
        reason,
        bytes_up,
        bytes_down,
        start,
    );
}

// ─── Восходящее прокси-соединение MTProto ───────────────────────────────────────

/// Подключенный восходящий прокси-сервер MTProto, готовый к подключению.
pub(crate) struct UpstreamConnection {
    pub(crate) reader: TcpReader,
    pub(crate) writer: TcpWriter,
    /// Шифрует данные, которые мы отправляем на вышестоящий прокси.
    pub(crate) enc: AesCtr256,
    /// Расшифровывает данные, которые мы получаем от вышестоящего прокси.
    pub(crate) dec: AesCtr256,
    /// Обертывается ли сеанс в записи данных приложения TLS (секреты `0xee` FakeTLS), а не
    /// отправляется как необработанный запутанный TCP.
    pub(crate) faketls: bool,
}

/// Подключитесь к вышестоящему прокси-серверу MTProto и выполните подтверждение связи клиента.
///
/// - `0xdd` или простые 16-байтовые секреты: стандартный запутанный TCP.
/// - Секреты `0xee` (≥17 байт): FakeTLS — отправляет TLS ClientHello с HMAC.
/// аутентификация, удаляет фальшивое рукопожатие сервера, а затем отправляет 64-байтовую
/// инициализацию MTProto внутри записи данных приложения TLS.
pub(crate) async fn connect_mtproto_upstream(
    proxy: &MtProtoProxy,
    dc_idx: i16,
    proto: ProtoTag,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> Option<UpstreamConnection> {
    let host = &proxy.host;
    let port = proxy.port;
    let key_bytes = proxy.secret_key();

    // ── TCP connect ───────────────────────────────────────────────────────
    let stream = match outbound.connect(host, port, timeout).await {
        Ok(s) => s,
        Err(e) => {
            warn!("[upstream] {}:{} connect error: {}", host, port, e);
            return None;
        }
    };
    let _ = stream.set_nodelay(true);

    let (handshake, enc, dec) = generate_client_handshake(key_bytes, dc_idx, proto);
    let (mut reader, mut writer) = stream.into_split();

    let Some(hostname) = proxy.faketls_hostname() else {
        // ── Путь MTProto Plain ───────────────────────────────────────────
        if let Err(e) = writer.write_all(&handshake).await {
            warn!("[upstream] {}:{} send handshake error: {}", host, port, e);
            return None;
        }

        return Some(UpstreamConnection {
            reader,
            writer,
            enc,
            dec,
            faketls: false,
        });
    };

    // ── Путь FakeTLS ────────────────────────────────────────────────── Создайте ClientHello с
    // аутентификацией HMAC.
    let mut client_hello = build_faketls_client_hello(hostname);
    sign_faketls_client_hello(&mut client_hello, key_bytes);

    if let Err(e) = writer.write_all(&client_hello).await {
        warn!(
            "[upstream] {}:{} FakeTLS send ClientHello error: {}",
            host, port, e
        );
        return None;
    }

    // Слейте фальшивый ответ на рукопожатие TLS сервера.
    if !matches!(
        tokio::time::timeout(timeout, drain_faketls_server_hello(&mut reader)).await,
        Ok(true)
    ) {
        warn!(
            "[upstream] {}:{} FakeTLS server handshake failed",
            host, port
        );
        return None;
    }

    if let Err(e) = write_tls_client_init(&mut writer, &handshake).await {
        warn!(
            "[upstream] {}:{} FakeTLS send MTProto init error: {}",
            host, port, e
        );
        return None;
    }

    Some(UpstreamConnection {
        reader,
        writer,
        enc,
        dec,
        faketls: true,
    })
}

// ─── Реле потока байтов.

/// Потоковый TCP и MTProxy после своих init-пакетов используют один и тот же
/// байтовый релей. Только upstream-секрет 0xee добавляет записи TLS.
struct RelayParams {
    label: SocketAddr,
    rem_reader: TcpReader,
    rem_writer: TcpWriter,
    ciphers: BridgeCiphers,
    faketls: bool,
    kind: &'static str,
    dc: u32,
    is_media: bool,
    observer: Option<Arc<dyn crate::router::TcpObserver>>,
}

fn bridge_relay(
    reader: ClientReader,
    writer: ClientWriter,
    params: RelayParams,
) -> impl Future<Output = ()> {
    let RelayParams {
        label,
        rem_reader,
        rem_writer,
        ciphers,
        faketls,
        kind,
        dc,
        is_media,
        observer,
    } = params;

    let BridgeCiphers {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ciphers;

    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));

    // ── Выгрузка: клиент → upstream ──────────────────────────────────────
    let upload = AbortOnDrop(tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));
        let observer = observer.clone();

        async move {
            let mut reader = reader;
            let mut rem_writer = rem_writer;
            // Размер рассчитан на сторону клиента; `write_tls_appdata` сам
            // режет данные под лимит записи TLS, поэтому больший read безопасен.
            let mut buf = reader.relay_buffer();

            loop {
                let n = match reader.read_relay(&mut buf).await {
                    Ok(0) => return BridgeEnd::ClientClosed,
                    Err(error) => {
                        if let Some(observer) = &observer {
                            observer.socket_error(&error);
                        }
                        return BridgeEnd::ClientReadError;
                    }
                    Ok(n) => n,
                };
                let chunk = &mut buf[..n];
                clt_dec.apply_keystream(chunk);
                tg_enc.apply_keystream(chunk);

                let written = if faketls {
                    write_tls_appdata(&mut rem_writer, chunk).await
                } else {
                    rem_writer.write_all(chunk).await
                };
                if let Err(error) = written {
                    if let Some(observer) = &observer {
                        observer.socket_error(&error);
                    }
                    return BridgeEnd::UpstreamSendError;
                }
                if let Some(observer) = &observer {
                    observer.upload(n);
                }

                bytes.add(n);
            }
        }
    }));

    // ── Загрузка: upstream → клиент ──────────────────────────────────────
    async move {
        let mut bytes_down = 0u64;
        let download = async {
            let mut rem_reader = rem_reader;
            let mut writer = writer;
            // В режиме FakeTLS буфер обязан вмещать целую запись:
            // `read_tls_appdata` иначе вернёт `Ok(0)`, что неотличимо от EOF.
            let mut buf = vec![
                0u8;
                if faketls {
                    CLIENT_READ_BUF_SIZE
                } else {
                    INITIAL_READ_BUF_SIZE
                }
            ];

            loop {
                let read = if faketls {
                    read_tls_appdata(&mut rem_reader, &mut buf).await
                } else {
                    rem_reader.read(&mut buf).await
                };
                let n = match read {
                    Ok(0) => return BridgeEnd::UpstreamClosed,
                    Err(error) => {
                        if let Some(observer) = &observer {
                            observer.socket_error(&error);
                        }
                        return BridgeEnd::UpstreamReadError;
                    }
                    Ok(n) => n,
                };

                if n == buf.len() && n < RELAY_BUF_SIZE {
                    buf.resize(RELAY_BUF_SIZE, 0);
                }
                let chunk = &mut buf[..n];
                tg_dec.apply_keystream(chunk);
                clt_enc.apply_keystream(chunk);

                if let Err(error) = writer.write_all(chunk).await {
                    if let Some(observer) = &observer {
                        observer.socket_error(&error);
                    }
                    return BridgeEnd::ClientWriteError;
                }
                if let Some(observer) = &observer {
                    observer.download(n);
                }

                bytes_down += n as u64;
            }
        };

        let reason = join_bridge(upload, download).await;
        if let Some(observer) = observer {
            observer.finished(reason);
        }
        let bytes_up = *bytes_up.lock().unwrap();

        log_session_closed(
            label, dc, is_media, kind, reason, bytes_up, bytes_down, start,
        );
    }
}

// ─── TCP резервный мост ──────────────────────────────────────────────────

async fn connect_tcp_fallback(
    reader: &ClientReader,
    dst: &str,
    route: &Route<'_>,
) -> Option<UpstreamConnection> {
    let label = route.label;
    let connect_timeout = route.timeouts.tcp_fallback;
    let remote = tokio::select! {
        result = route.runtime.outbound().connect(dst, 443, connect_timeout) => match result {
            Ok(stream) => stream,
            Err(e) => {
                warn!("[{}] TCP fallback connect failed: {}", label, e);
                return None;
            }
        },
        _ = reader.wait_for_disconnect(connect_timeout, false) => return None,
    };

    let _ = remote.set_nodelay(true);
    let (rem_reader, mut rem_writer) = remote.into_split();

    let relay_init = generate_relay_init(route.proto, route.dc_idx);
    if let Err(e) = rem_writer.write_all(&relay_init).await {
        warn!("[{}] TCP fallback: send relay init failed: {}", label, e);
        return None;
    }

    let (enc, dec) = build_raw_ciphers(&relay_init);
    Some(UpstreamConnection {
        reader: rem_reader,
        writer: rem_writer,
        enc,
        dec,
        faketls: false,
    })
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Дождаться первого завершившегося направления моста и сразу отменить второе.
///
/// Загрузку опрашивает существующая задача клиента, отдельная задача нужна
/// только выгрузке. При закрытии любой стороны вторая отменяется немедленно:
/// ожидание обеих оставляло «зомби»-соединения и исчерпывало лимит дескрипторов.
async fn join_bridge<D>(mut upload: AbortOnDrop<BridgeEnd>, download: D) -> BridgeEnd
where
    D: Future<Output = BridgeEnd>,
{
    tokio::pin!(download);

    tokio::select! {
        result = &mut upload.0 => result.unwrap_or(BridgeEnd::TaskFailed),
        reason = &mut download => {
            upload.0.abort();
            let _ = (&mut upload.0).await;
            reason
        }
    }
}

struct UploadCounter {
    shared: Arc<StdMutex<u64>>,
    bytes: u64,
}

impl UploadCounter {
    fn new(shared: Arc<StdMutex<u64>>) -> Self {
        Self { shared, bytes: 0 }
    }

    fn add(&mut self, n: usize) {
        self.bytes += n as u64;
    }
}

impl Drop for UploadCounter {
    fn drop(&mut self) {
        *self.shared.lock().unwrap() = self.bytes;
    }
}

#[allow(clippy::too_many_arguments)]
fn log_session_closed(
    label: SocketAddr,
    dc: u32,
    is_media: bool,
    kind: &str,
    closed_by: BridgeEnd,
    bytes_up: u64,
    bytes_down: u64,
    start: Instant,
) {
    info!(
        "[{}] DC{}{} {} session closed ({:?}): ↑{}  ↓{}  {:.1}s",
        label,
        dc,
        media_tag(is_media),
        kind,
        closed_by,
        human_bytes(bytes_up),
        human_bytes(bytes_down),
        start.elapsed().as_secs_f32()
    );
}

pub fn split_mtproto_init_and_pending(data: &[u8]) -> Option<([u8; 64], Vec<u8>)> {
    if data.len() < 64 {
        return None;
    }

    let mut handshake_buf = [0u8; 64];
    handshake_buf.copy_from_slice(&data[..64]);

    Some((handshake_buf, data[64..].to_vec()))
}

fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];

    let mut v = n as f64;
    for unit in UNITS {
        if v < 1024.0 {
            return format!("{:.1}{}", v, unit);
        }
        v /= 1024.0;
    }

    format!("{:.1}PB", v)
}

#[cfg(test)]
mod tests;
