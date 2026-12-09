//! Прозрачный MTProto перехват, выбор WSS fallback и передача потока.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::bridge::{MEDIA_RESPONSE_TIMEOUT, ResponseProgress};
use crate::config::Config;
use crate::dc_map::RouteLookupError;
use crate::routing::{self, Upstream};
use crate::runtime::Runtime;
use crate::stats::ConnectionTelemetry;
use crate::transparent;
use crate::ws_client::{CooldownMap, media_tag};

const INITIAL_PREFIX_LEN: usize = 8;
const DIRECT_RETRY_DELAY: Duration = Duration::from_secs(30);
pub(crate) type DirectRecoveryKey = (
    SocketAddr,
    Option<u32>,
    bool,
    crate::crypto::ProtoTag,
    usize,
);
static DIRECT_RECOVERY_WAIT: CooldownMap<DirectRecoveryKey> = CooldownMap::new();

pub(crate) fn direct_tcp_cooling(key: &DirectRecoveryKey) -> bool {
    DIRECT_RECOVERY_WAIT.active(key)
}

pub(crate) fn record_direct_tcp_failure(key: DirectRecoveryKey) {
    DIRECT_RECOVERY_WAIT.fail(key, DIRECT_RETRY_DELAY);
}

#[derive(Clone, Copy)]
enum TrafficDirection {
    FromClients,
    FromUpstreams,
}

struct TelemetryStream<'a, S> {
    stream: &'a mut S,
    telemetry: Option<ConnectionTelemetry>,
    direction: TrafficDirection,
    first_response: Option<&'a ResponseProgress>,
}

impl<S: AsyncRead + Unpin> AsyncRead for TelemetryStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let previous_len = buffer.filled().len();
        let result = Pin::new(&mut *this.stream).poll_read(context, buffer);
        if matches!(&result, Poll::Ready(Ok(()))) {
            let bytes = buffer.filled().len().saturating_sub(previous_len) as u64;
            if bytes != 0
                && let Some(progress) = this.first_response.take()
            {
                progress.received();
            }
            if let Some(telemetry) = this.telemetry.as_ref() {
                match this.direction {
                    TrafficDirection::FromClients => telemetry.record_client_bytes(bytes),
                    TrafficDirection::FromUpstreams => telemetry.record_upstream_bytes(bytes),
                }
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TelemetryStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.stream).poll_write(context, buffer);
        if matches!(result, Poll::Ready(Ok(bytes)) if bytes != 0)
            && let Some(progress) = this.first_response
        {
            progress.sent();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().stream).poll_shutdown(context)
    }
}

async fn copy_bidirectional_with_telemetry<C, U>(
    client: &mut C,
    upstream: &mut U,
    telemetry: Option<ConnectionTelemetry>,
    first_response: Option<&ResponseProgress>,
) -> io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut client = TelemetryStream {
        stream: client,
        telemetry: telemetry.clone(),
        direction: TrafficDirection::FromClients,
        first_response: None,
    };
    let mut upstream = TelemetryStream {
        stream: upstream,
        telemetry,
        direction: TrafficDirection::FromUpstreams,
        first_response,
    };
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await
}

async fn read_client_exact(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    telemetry: &ConnectionTelemetry,
) -> io::Result<()> {
    let mut stream = TelemetryStream {
        stream,
        telemetry: Some(telemetry.clone()),
        direction: TrafficDirection::FromClients,
        first_response: None,
    };
    stream.read_exact(buffer).await?;
    Ok(())
}

async fn read_initial_prefix(
    stream: &mut TcpStream,
    telemetry: &ConnectionTelemetry,
) -> io::Result<[u8; INITIAL_PREFIX_LEN]> {
    let mut prefix = [0u8; INITIAL_PREFIX_LEN];
    read_client_exact(stream, &mut prefix, telemetry).await?;
    Ok(prefix)
}

pub(crate) fn should_forward_unmapped_direct(
    error: &RouteLookupError,
    init: &transparent::ClientInit,
) -> bool {
    !init.used_official_secret
        && matches!(
            error,
            RouteLookupError::AddressNotListed | RouteLookupError::Ambiguous
        )
}

pub(crate) fn dc_candidate_for_unmapped(destination: SocketAddr) -> Option<u32> {
    // Точный адрес подтвердил DC5 в аутентифицированном help.getConfig.
    (destination.port() == 443
        && destination.ip().to_canonical() == Ipv4Addr::new(91, 108, 56, 137))
    .then_some(5)
}

async fn wait_for_client_reset(client: &TcpStream) {
    // EPOLLERR distinguishes RST from a TCP read-side EOF, including when
    // client data is already queued and there is no reader during dialing.
    let _ = client
        .async_io(Interest::ERROR, || {
            client
                .take_error()?
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
        })
        .await;
}

async fn complete_unless_client_resets<F: Future>(
    client: &TcpStream,
    operation: F,
) -> Option<F::Output> {
    tokio::select! {
        result = operation => Some(result),
        _ = wait_for_client_reset(client) => None,
    }
}

struct DirectPayload {
    initial: [u8; crate::crypto::HANDSHAKE_LEN],
    destination: SocketAddr,
    peer: SocketAddr,
    is_media: bool,
    transport: &'static str,
    telemetry: Option<ConnectionTelemetry>,
    recovery: Option<DirectRecoveryKey>,
    watch_first_response: bool,
}

async fn bridge_direct_payload(
    mut client: TcpStream,
    payload: DirectPayload,
    timeout: Duration,
    runtime: Arc<Runtime>,
) {
    if payload
        .recovery
        .is_some_and(|key| DIRECT_RECOVERY_WAIT.active(&key))
    {
        if let Some(telemetry) = &payload.telemetry {
            telemetry.mark_cooldown("direct", "tcp_passthrough");
        }
        return;
    }
    let attempt = payload
        .telemetry
        .as_ref()
        .map(|telemetry| telemetry.begin_attempt("direct", "tcp_passthrough"));
    let host = payload.destination.ip().to_string();
    let connect = runtime
        .outbound()
        .connect(&host, payload.destination.port(), timeout);
    let Some(result) = complete_unless_client_resets(&client, connect).await else {
        drop(attempt);
        debug!(
            "[{}] клиент сбросил соединение во время выбора прямого TCP-маршрута",
            payload.peer
        );
        return;
    };
    match result {
        Ok(mut remote) => {
            if let Err(error) = remote.write_all(&payload.initial).await {
                if let Some(key) = payload.recovery {
                    DIRECT_RECOVERY_WAIT.fail(key, DIRECT_RETRY_DELAY);
                }
                if let Some(attempt) = attempt {
                    attempt.finish("failed");
                }
                warn!(
                    "[{}] не удалось передать начальные данные по маршруту {} к {}: {}",
                    payload.peer, payload.transport, payload.destination, error
                );
                return;
            }
            if let Some(attempt) = attempt {
                attempt.finish("connected");
            }
            if let Some(telemetry) = payload.telemetry.as_ref() {
                telemetry.select_transport("direct", "tcp_passthrough");
                telemetry.set_upstream(None, payload.destination.ip(), "tcp");
            }
            let watch = payload
                .recovery
                .filter(|_| payload.watch_first_response)
                .map(|key| (ResponseProgress::default(), key));
            let relay = copy_bidirectional_with_telemetry(
                &mut client,
                &mut remote,
                payload.telemetry.clone(),
                watch.as_ref().map(|(progress, _)| progress),
            );
            let result = if let Some((progress, key)) = &watch {
                tokio::select! {
                    result = relay => result,
                    _ = progress.stalled(MEDIA_RESPONSE_TIMEOUT) => {
                        DIRECT_RECOVERY_WAIT.fail(*key, DIRECT_RETRY_DELAY);
                        runtime.stats().record_failure("tcp_stall");
                        warn!(
                            "[{}] TCP к {} не передал первый ответ; ожидаю новое соединение клиента",
                            payload.peer, payload.destination
                        );
                        // Пакет уже передан upstream. Новый сеанс начинает клиент.
                        return;
                    }
                }
            } else {
                relay.await
            };
            match result {
                Ok((bytes_up, bytes_down)) => info!(
                    "[{}] маршрут {} к исходному назначению {}{} завершён: вверх {} байт, вниз {} байт",
                    payload.peer,
                    payload.transport,
                    payload.destination,
                    media_tag(payload.is_media),
                    bytes_up + payload.initial.len() as u64,
                    bytes_down
                ),
                Err(error) => debug!(
                    "[{}] поток маршрута {} к {}{} завершился с ошибкой: {}",
                    payload.peer,
                    payload.transport,
                    payload.destination,
                    media_tag(payload.is_media),
                    error
                ),
            }
        }
        Err(error) => {
            runtime.stats().record_failure(if error.timed_out {
                "tcp_timeout"
            } else {
                "tcp"
            });
            if let Some(attempt) = attempt {
                attempt.finish("failed");
            }
            warn!(
                "[{}] не удалось открыть маршрут {} к исходному назначению {}: {}",
                payload.peer, payload.transport, payload.destination, error
            );
            if let Some(key) = payload.recovery {
                DIRECT_RECOVERY_WAIT.fail(key, DIRECT_RETRY_DELAY);
            }
        }
    }
}

/// Путь для прозрачного перехвата правилами REDIRECT на роутере. Начальный
/// пакет обычного obfuscated2 определяет только формат MTProto.
/// DC и media определяются по SO_ORIGINAL_DST и карте dcOption.
/// Начальный пакет и все последующие байты передаются выбранному узлу без изменений.
pub async fn handle_transparent_client_with_runtime(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    runtime: Arc<Runtime>,
    telemetry: ConnectionTelemetry,
) {
    telemetry.set_stage("reading_original_destination");
    let destination = match transparent::original_destination(&stream) {
        Ok(destination) => match destination {
            SocketAddr::V6(address) => address
                .ip()
                .to_ipv4_mapped()
                .map_or(destination, |ip| SocketAddr::new(ip.into(), address.port())),
            SocketAddr::V4(_) => destination,
        },
        Err(error) => {
            warn!(
                "[{}] прозрачное перенаправление: SO_ORIGINAL_DST недоступен: {}",
                peer, error
            );
            return;
        }
    };
    debug!(
        "[{}] исходное назначение прозрачного потока: {}",
        peer, destination
    );
    if !transparent::destination_allowed(
        destination,
        &config.transparent_ports,
        &config.transparent_cidrs,
    ) {
        debug!(
            "[{}] прозрачное перенаправление отклонено политикой портов/CIDR/self-dial: {}",
            peer, destination
        );
        return;
    }
    let _ = stream.set_nodelay(true);

    let handshake_deadline =
        tokio::time::Instant::now() + Duration::from_secs(config.handshake_timeout);
    let first_bytes = match tokio::time::timeout_at(
        handshake_deadline,
        read_initial_prefix(&mut stream, &telemetry),
    )
    .await
    {
        Ok(Ok(prefix)) => prefix,
        Ok(Err(error)) => {
            debug!(
                "[{}] не удалось прочитать начало MTProto-потока: {}",
                peer, error
            );
            return;
        }
        Err(_) => {
            debug!("[{}] истекло время ожидания начала MTProto-потока", peer);
            return;
        }
    };

    let mut init = [0u8; crate::crypto::HANDSHAKE_LEN];
    init[..INITIAL_PREFIX_LEN].copy_from_slice(&first_bytes);
    match tokio::time::timeout_at(
        handshake_deadline,
        read_client_exact(&mut stream, &mut init[INITIAL_PREFIX_LEN..], &telemetry),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!(
                "[{}] не удалось прочитать начальный пакет obfuscated2: {}",
                peer, error
            );
            return;
        }
        Err(_) => {
            debug!(
                "[{}] истекло время ожидания начального пакета obfuscated2",
                peer
            );
            return;
        }
    }
    let secret_candidates = runtime
        .dc_map()
        .handshake_secrets_for(destination.ip(), destination.port());
    let Some(init_info) = transparent::parse_client_init_with_secrets(&init, &secret_candidates)
    else {
        debug!(
            "[{}] неизвестное или повреждённое рукопожатие MTProto для назначения {}",
            peer, destination
        );
        return;
    };
    let direct_timeout = Duration::from_secs(config.tcp_fallback_timeout);
    let recovery_key = |dc, is_media| {
        (
            destination,
            dc,
            is_media,
            init_info.proto,
            runtime.outbound().network().generation(),
        )
    };
    let route = runtime.dc_map().resolve_transparent_client(
        destination.ip(),
        destination.port(),
        &init_info,
    );
    let (dc, is_media, unlisted_cf_route) = match route {
        Ok((endpoint, map_source)) => {
            let is_media = init_info.is_media || endpoint.media_only;
            telemetry.set_dc(endpoint.id, is_media);
            telemetry.set_stage("routing");
            info!(
                "[{}] dcOption для {}: DC{}{}, карта={}, CDN={}, TCP-only={}, this-port-only={}, порт опции={}, порт клиента={}",
                peer,
                destination,
                endpoint.id,
                media_tag(is_media),
                map_source.as_str(),
                endpoint.cdn,
                endpoint.tcpo_only,
                endpoint.this_port_only,
                endpoint.port,
                destination.port()
            );
            match transparent::select_transparent_route(&init_info, Some(&endpoint)) {
                transparent::TransparentSelection::DirectTcp { is_media, .. } => {
                    info!(
                        "[{}] DC{} направляется только прямым TCP к исходному назначению {} (official secret={}, CDN={}, TCP-only={})",
                        peer,
                        endpoint.id,
                        destination,
                        init_info.used_official_secret,
                        endpoint.cdn,
                        endpoint.tcpo_only
                    );
                    bridge_direct_payload(
                        stream,
                        DirectPayload {
                            initial: init,
                            destination,
                            peer,
                            is_media,
                            transport: "прямой TCP",
                            telemetry: Some(telemetry),
                            recovery: Some(recovery_key(Some(endpoint.id), is_media)),
                            watch_first_response: false,
                        },
                        direct_timeout,
                        Arc::clone(&runtime),
                    )
                    .await;
                    return;
                }
                transparent::TransparentSelection::Reject => {
                    warn!(
                        "[{}] прозрачный маршрут отклонён: DC-hint не подтверждён dcOption",
                        peer
                    );
                    return;
                }
                transparent::TransparentSelection::Wss { dc, is_media } => (dc, is_media, false),
            }
        }
        Err(error) if should_forward_unmapped_direct(&error, &init_info) => {
            runtime.dc_map().request_refresh();
            let cf_dc = dc_candidate_for_unmapped(destination).filter(|_| {
                error == RouteLookupError::AddressNotListed
                    && routing::has_cf_fallback(&config, &runtime)
            });
            let Some(dc) = cf_dc else {
                bridge_direct_payload(
                    stream,
                    DirectPayload {
                        initial: init,
                        destination,
                        peer,
                        is_media: init_info.is_media,
                        transport: "прямой TCP",
                        telemetry: Some(telemetry),
                        recovery: Some(recovery_key(init_info.dc, init_info.is_media)),
                        watch_first_response: false,
                    },
                    direct_timeout,
                    runtime.clone(),
                )
                .await;
                return;
            };
            info!(
                "[{}] {} отсутствует в карте; использую CF-маршрут к DC{}{}",
                peer,
                destination,
                dc,
                media_tag(init_info.is_media)
            );
            telemetry.set_dc(dc, init_info.is_media);
            telemetry.set_stage("routing");
            (dc, init_info.is_media, true)
        }
        Err(error) => {
            warn!(
                "[{}] прозрачный маршрут отклонён для {}: {} (DC из рукопожатия: {:?}, media: {})",
                peer, destination, error, init_info.dc, init_info.is_media
            );
            return;
        }
    };
    let label = peer;
    let target_ip = destination.ip().to_string();
    let route = routing::Route::new(
        label,
        &config,
        &runtime,
        dc,
        is_media,
        Some(telemetry.clone()),
    );
    let tcp_fallback_timeout = route.tcp_fallback_timeout();
    let tcp_failure_cooldown = route.tcp_fallback_failure_cooldown();
    let upstream = async {
        if unlisted_cf_route {
            route
                .cf_tiers(&target_ip, "адрес отсутствует в карте DC")
                .await
        } else {
            routing::select_upstream(&route, &target_ip).await
        }
    };
    let upstream = match complete_unless_client_resets(&stream, upstream).await {
        Some(Some(upstream)) => upstream,
        // The CF chain failed before any client bytes were forwarded. The
        // original destination is still safe to try without replaying data.
        Some(None) if unlisted_cf_route && !direct_timeout.is_zero() => {
            bridge_direct_payload(
                stream,
                DirectPayload {
                    initial: init,
                    destination,
                    peer,
                    is_media,
                    transport: "резервный TCP",
                    telemetry: Some(telemetry),
                    recovery: Some(recovery_key(Some(dc), is_media)),
                    watch_first_response: true,
                },
                direct_timeout,
                runtime.clone(),
            )
            .await;
            return;
        }
        Some(None) | None => return,
    };
    match upstream {
        Upstream::Ws {
            ws,
            framing,
            route_type,
            feedback,
        } => {
            let (branch, transport) = match route_type {
                "прямой WSS" => ("direct", "direct_wss"),
                "WSS через Cloudflare Worker" => ("fallback", "cloudflare_worker"),
                "WSS через Cloudflare proxy" => ("fallback", "cloudflare_proxy"),
                _ => ("fallback", "unknown_wss"),
            };
            telemetry.select_transport(branch, transport);
            if let Some((host, edge)) = feedback.edge() {
                telemetry.set_upstream(
                    Some(host),
                    edge.ip(),
                    if edge.port() == 80 {
                        "ws/80"
                    } else {
                        "wss/443"
                    },
                );
            } else if let Some(edge) = crate::ws_client::ws_peer(&ws) {
                telemetry.set_upstream(None, edge.ip(), "wss/443");
            }
            let _wss_connection = runtime.stats().wss_connection();
            crate::bridge::bridge_transparent_ws(
                stream,
                *ws,
                init,
                label,
                destination,
                dc,
                is_media,
                init_info.proto,
                framing,
                route_type,
                feedback,
                telemetry.clone(),
                runtime.stats().memory_budget(),
                (is_media && routing::has_cf_fallback(&config, &runtime)) || unlisted_cf_route,
            )
            .await;
        }
        Upstream::H2 {
            client,
            zone,
            mut route,
        } => {
            telemetry.select_transport("fallback", "cloudflare_h2");
            telemetry.set_upstream(Some(&client.host), client.peer.ip(), "h2/443");
            if let Err(error) = client
                .relay(stream, init, init_info.proto, &mut route, &telemetry)
                .await
            {
                if error.is_upstream_failure() {
                    route.failed(&zone);
                    runtime.stats().record_mtproto_failure(error.stage);
                    if error.http_status == Some(429) {
                        runtime.cf_domain_pool().mark_rate_limited(&zone);
                    }
                    telemetry.set_stage("mtproto_upstream_error");
                }
                warn!(
                    "[{}] DC{}m: HTTP/2 /api через {} закрыт: {}: {}",
                    label, dc, zone, error.stage, error.reason
                );
            }
        }
        Upstream::Tcp(host) => {
            let (fallback_host, fallback_port) =
                transparent::tcp_fallback_target(&host, destination);
            let attempt = telemetry.begin_attempt("fallback", "tcp_fallback");
            let connect =
                runtime
                    .outbound()
                    .connect(&fallback_host, fallback_port, tcp_fallback_timeout);
            let Some(result) = complete_unless_client_resets(&stream, connect).await else {
                debug!(
                    "[{}] клиент сбросил соединение во время выбора резервного TCP",
                    peer
                );
                return;
            };
            match result {
                Ok(mut remote) => {
                    routing::record_tcp_connect_success(dc, is_media, &target_ip);
                    if let Err(error) = remote.write_all(&init).await {
                        routing::record_tcp_connect_failure(
                            dc,
                            is_media,
                            &target_ip,
                            tcp_failure_cooldown,
                        );
                        attempt.finish("failed");
                        telemetry.mark_cooldown("fallback", "tcp_fallback");
                        warn!(
                            "[{}] не удалось передать начальный пакет по резервному TCP: {}",
                            peer, error
                        );
                        return;
                    }
                    attempt.finish("connected");
                    telemetry.select_transport("fallback", "tcp_fallback");
                    if let Ok(edge) = remote.peer_addr() {
                        telemetry.set_upstream(None, edge.ip(), "tcp");
                    }
                    let mut client = stream;
                    match copy_bidirectional_with_telemetry(
                        &mut client,
                        &mut remote,
                        Some(telemetry.clone()),
                        None,
                    )
                    .await
                    {
                        Ok((bytes_up, bytes_down)) => info!(
                            "[{}] прозрачный маршрут=резервный TCP DC{}{} закрыт клиентом: вверх {} байт, вниз {} байт",
                            peer,
                            dc,
                            media_tag(is_media),
                            bytes_up,
                            bytes_down
                        ),
                        Err(error) => debug!(
                            "[{}] прозрачный маршрут=резервный TCP DC{}{} закрыт с ошибкой: {}",
                            peer,
                            dc,
                            media_tag(is_media),
                            error
                        ),
                    }
                }
                Err(error) => {
                    attempt.finish("failed");
                    routing::record_tcp_connect_failure(
                        dc,
                        is_media,
                        &target_ip,
                        tcp_failure_cooldown,
                    );
                    telemetry.mark_cooldown("fallback", "tcp_fallback");
                    warn!(
                        "[{}] не удалось открыть резервное TCP-соединение с {}: {}; маршрут приостановлен на {} с",
                        peer,
                        host,
                        error,
                        tcp_failure_cooldown.as_secs()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DIRECT_RECOVERY_WAIT, DirectPayload, TelemetryStream, TrafficDirection,
        bridge_direct_payload, complete_unless_client_resets, copy_bidirectional_with_telemetry,
        dc_candidate_for_unmapped, should_forward_unmapped_direct,
    };
    use crate::dc_map::{DcEndpoint, DcMapStore, DcSnapshot, RouteLookupError, lookup_endpoint};
    use crate::outbound::OutboundConnector;
    use crate::runtime::Runtime;
    use crate::stats::RuntimeStats;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn tcp_учитывает_полученные_байты_до_их_пересылки() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        let (mut proxy, mut peer) = tokio::io::duplex(64);
        let mut proxy = TelemetryStream {
            stream: &mut proxy,
            telemetry: Some(telemetry),
            direction: TrafficDirection::FromClients,
            first_response: None,
        };

        peer.write_all(b"received").await.unwrap();
        let mut received = [0; 8];
        proxy.read_exact(&mut received).await.unwrap();

        assert_eq!(&received, b"received");
        assert_eq!(stats.snapshot().active_sessions[0].bytes_from_clients, 8);
        assert_eq!(stats.snapshot().active_sessions[0].bytes_from_upstreams, 0);
        drop(guard);
    }

    #[tokio::test]
    async fn прозрачный_tcp_учитывает_байты_обоих_направлений() {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let telemetry = guard.telemetry();
        let (mut client_peer, mut client_proxy) = tokio::io::duplex(64);
        let (mut upstream_proxy, mut upstream_peer) = tokio::io::duplex(64);

        let relay = copy_bidirectional_with_telemetry(
            &mut client_proxy,
            &mut upstream_proxy,
            Some(telemetry),
            None,
        );
        let peers = async {
            client_peer.write_all(b"request-upstream").await.unwrap();
            client_peer.shutdown().await.unwrap();
            let mut request = vec![0; b"request-upstream".len()];
            upstream_peer.read_exact(&mut request).await.unwrap();
            assert_eq!(request, b"request-upstream");

            upstream_peer.write_all(b"reply-client").await.unwrap();
            upstream_peer.shutdown().await.unwrap();
            let mut response = vec![0; b"reply-client".len()];
            client_peer.read_exact(&mut response).await.unwrap();
            assert_eq!(response, b"reply-client");
        };
        let (result, ()) = tokio::join!(relay, peers);

        assert_eq!(
            result.unwrap(),
            (
                b"request-upstream".len() as u64,
                b"reply-client".len() as u64
            )
        );
        let session = &stats.snapshot().active_sessions[0];
        assert_eq!(session.bytes_from_clients, b"request-upstream".len() as u64);
        assert_eq!(session.bytes_from_upstreams, b"reply-client".len() as u64);
        drop(guard);
    }

    #[test]
    fn unknown_or_ambiguous_destination_is_direct_only_for_unsecret_handshakes() {
        let mut init = crate::transparent::ClientInit {
            dc: None,
            is_media: false,
            proto: crate::crypto::ProtoTag::Intermediate,
            used_official_secret: false,
        };
        for error in [
            RouteLookupError::AddressNotListed,
            RouteLookupError::Ambiguous,
        ] {
            assert!(should_forward_unmapped_direct(&error, &init));
        }
        for error in [
            RouteLookupError::MediaFlagMismatch,
            RouteLookupError::DcMismatch,
            RouteLookupError::PortNotAllowed,
        ] {
            assert!(!should_forward_unmapped_direct(&error, &init));
        }
        init.used_official_secret = true;
        assert!(!should_forward_unmapped_direct(
            &RouteLookupError::AddressNotListed,
            &init
        ));
    }

    #[test]
    fn observed_unmapped_addresses_use_exact_direct_fallback_with_or_without_hint() {
        let store = DcMapStore::without_cache("/tmp/tg-transparent-unmapped-test.json");
        for (address, dc) in [("149.154.167.43", 2), ("91.108.56.137", 5)] {
            for hint in [None, Some(dc)] {
                let error = store
                    .resolve_for_transparent_with_source(address.parse().unwrap(), 443, true, hint)
                    .unwrap_err();
                assert_eq!(error, RouteLookupError::AddressNotListed, "{address}");
            }
        }
    }

    #[test]
    fn dc2_media_443_and_5222_ignore_unsecret_padding_without_weakening_proxy_checks() {
        use crate::crypto::{ProtoTag, generate_client_handshake, generate_relay_init};
        use crate::transparent::{parse_client_init, parse_client_init_with_secrets};

        let store = DcMapStore::without_cache("unused");
        let address = "149.154.167.151".parse().unwrap();
        for port in [443, 5222] {
            for padding in [0, 222, 572, -222, -572] {
                let packet = generate_relay_init(ProtoTag::Intermediate, padding);
                let init = parse_client_init(&packet).unwrap();
                let (endpoint, _) = store
                    .resolve_transparent_client(address, port, &init)
                    .unwrap();
                assert_eq!(
                    (endpoint.id, endpoint.media_only, endpoint.port),
                    (2, true, port)
                );
            }
            for (dc, expected) in [
                (222, RouteLookupError::MediaFlagMismatch),
                (572, RouteLookupError::MediaFlagMismatch),
                (-222, RouteLookupError::DcMismatch),
                (-572, RouteLookupError::DcMismatch),
            ] {
                let secret = vec![0x12, 0x34, 0x56, 0x78];
                let (packet, _, _) = generate_client_handshake(&secret, dc, ProtoTag::Intermediate);
                let init = parse_client_init_with_secrets(&packet, &[secret]).unwrap();
                assert_eq!(
                    store.resolve_transparent_client(address, port, &init),
                    Err(expected)
                );
            }
        }
    }

    #[test]
    fn official_regular_dc_option_keeps_media_session_and_media_only_validation() {
        let now = 1_800_000_000;
        let regular = DcEndpoint {
            id: 2,
            address: "149.154.167.151".parse::<IpAddr>().unwrap(),
            port: 443,
            ipv6: false,
            media_only: false,
            tcpo_only: false,
            cdn: false,
            is_static: false,
            this_port_only: false,
            secret: None,
            last_seen: now,
        };
        let snapshot = DcSnapshot {
            schema_version: 1,
            fetched_at: now,
            config_date: now,
            config_expires: now + 86_400,
            this_dc: 2,
            endpoints: vec![regular],
        };
        let route = lookup_endpoint(
            &snapshot,
            "149.154.167.151".parse().unwrap(),
            443,
            true,
            Some(2),
        )
        .unwrap();
        assert!(!route.media_only);

        let mut media_only_snapshot = snapshot;
        media_only_snapshot.endpoints[0].media_only = true;
        assert_eq!(
            lookup_endpoint(
                &media_only_snapshot,
                "149.154.167.151".parse().unwrap(),
                443,
                false,
                Some(2),
            ),
            Err(RouteLookupError::MediaFlagMismatch)
        );
    }

    #[tokio::test]
    async fn unmapped_connection_passes_the_same_destination_and_mtproto_bytes_directly() {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = target.local_addr().unwrap();
        let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(client_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, peer) = client_listener.accept().await.unwrap();
        let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
        let init = [0x5a; 64];
        let forward = tokio::spawn(bridge_direct_payload(
            proxy_side,
            DirectPayload {
                initial: init,
                destination,
                peer,
                is_media: true,
                transport: "прямой TCP",
                telemetry: None,
                recovery: None,
                watch_first_response: false,
            },
            Duration::from_secs(1),
            runtime,
        ));

        client.write_all(b"data").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut upstream, _) = target.accept().await.unwrap();
        let mut received_init = [0; 64];
        upstream.read_exact(&mut received_init).await.unwrap();
        let mut received_payload = [0; 4];
        upstream.read_exact(&mut received_payload).await.unwrap();
        assert_eq!(received_init, init);
        assert_eq!(&received_payload, b"data");
        upstream.write_all(b"resPQ").await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut response = [0; 5];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"resPQ");
        forward.await.unwrap();
    }

    #[tokio::test]
    async fn direct_tcp_refusal_only_cools_the_failed_route() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let destination = socket.local_addr().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, peer) = listener.accept().await.unwrap();
        let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
        let proto = crate::crypto::ProtoTag::Intermediate;
        let recovery = (destination, Some(2), true, proto, 0);
        bridge_direct_payload(
            proxy_side,
            DirectPayload {
                initial: [0; crate::crypto::HANDSHAKE_LEN],
                destination,
                peer,
                is_media: true,
                transport: "прямой TCP",
                telemetry: None,
                recovery: Some(recovery),
                watch_first_response: false,
            },
            Duration::from_secs(1),
            runtime,
        )
        .await;

        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(DIRECT_RECOVERY_WAIT.active(&recovery));
        assert!(!DIRECT_RECOVERY_WAIT.active(&(destination, Some(2), false, proto, 0)));
        assert!(!DIRECT_RECOVERY_WAIT.active(&(destination, Some(2), true, proto, 1)));
        assert!(!DIRECT_RECOVERY_WAIT.active(&(destination, Some(4), true, proto, 0)));
        DIRECT_RECOVERY_WAIT.clear(&recovery);
    }

    #[tokio::test(start_paused = true)]
    async fn direct_recovery_releases_client_after_a_request_without_reply() {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = target.local_addr().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, peer) = listener.accept().await.unwrap();
        let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
        let proto = crate::crypto::ProtoTag::Intermediate;
        let recovery = (destination, Some(5), true, proto, 0);
        let relay = tokio::spawn(bridge_direct_payload(
            proxy_side,
            DirectPayload {
                initial: [0x5a; 64],
                destination,
                peer,
                is_media: true,
                transport: "резервный TCP",
                telemetry: None,
                recovery: Some(recovery),
                watch_first_response: true,
            },
            Duration::from_secs(1),
            runtime,
        ));
        let (mut upstream, _) = target.accept().await.unwrap();
        let mut initial = [0; 64];
        upstream.read_exact(&mut initial).await.unwrap();
        assert_eq!(initial, [0x5a; 64]);
        let deadline = super::MEDIA_RESPONSE_TIMEOUT;
        tokio::time::advance(deadline * 2).await;
        assert!(!relay.is_finished(), "init alone must not arm the deadline");

        client.write_all(b"msg").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        upstream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"msg");
        tokio::time::advance(deadline).await;
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(DIRECT_RECOVERY_WAIT.active(&recovery));
        assert!(!DIRECT_RECOVERY_WAIT.active(&(destination, Some(5), true, proto, 1)));
        DIRECT_RECOVERY_WAIT.clear(&recovery);
    }

    #[test]
    fn unmapped_cloudflare_route_requires_the_exact_verified_endpoint() {
        for address in ["91.108.56.137:443", "[::ffff:91.108.56.137]:443"] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), Some(5));
        }
        for address in [
            "91.108.56.137:5222",
            "8.8.8.8:443",
            "149.154.167.199:443",
            "[2001:b28:f23c:f001::be]:443",
        ] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), None);
        }
    }

    #[tokio::test]
    async fn reset_client_cancels_pending_route_selection() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();

        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_for_operation = Arc::clone(&dropped);
        let operation = async move {
            let _drop_flag = DropFlag(dropped_for_operation);
            std::future::pending::<()>().await;
        };
        let task =
            tokio::spawn(
                async move { complete_unless_client_resets(&proxy_side, operation).await },
            );
        drop(client);

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap(),
            None
        );
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn tcp_half_close_does_not_cancel_pending_route_selection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy_side, _) = listener.accept().await.unwrap();
        client.shutdown().await.unwrap();

        let result = complete_unless_client_resets(&proxy_side, async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            7
        })
        .await;

        assert_eq!(result, Some(7));
    }
}
