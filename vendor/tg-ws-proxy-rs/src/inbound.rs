//! Входящий уровень: каждый протокол прослушивателя превращает клиента в
//! [`Session`], и все, что после этого, является общим.
//!
//! Входящему сигналу принадлежит только свое рукопожатие — секретная проверка MTProto и камуфляж
//! FakeTLS, поиск пункта назначения SOCKS5 — до момента, когда становятся известны DC, транспортный
//! кадр и обфускация клиента, если таковая имеется. [`serve`] ограничивает каждое рукопожатие одним
//! и тем же тайм-аутом; Затем `proxy` единожды создает инициализацию реле и шифры на стороне
//! Telegram и запускает лестницу маршрутизации и мосты, ни один из которых не знает, к какому
//! прослушивателю пришел клиент.
//!
//! Новый протокол слушателя — это реализация [`Inbound`] плюс привязанный к нему [`Listener`] в
//! `server`.

pub(crate) mod mtproto;
#[cfg(target_os = "linux")]
mod redirect;
pub mod socks;
#[cfg(target_os = "linux")]
mod transparent;

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::future::Either;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tracing::debug;

use crate::config::Config;
use crate::crypto::{AesCtr256, ProtoTag};
use crate::faketls::{
    TLS_MAX_RECORD_PAYLOAD, TLS_READ_HEADROOM, read_tls_appdata, write_tls_appdata,
};
use crate::inbound::mtproto::MtProto;
use crate::inbound::socks::Socks5;
use crate::pool::WsPool;
use crate::proxy;
use crate::runtime::Runtime;

/// Клиент, чье входящее рукопожатие выполнено, в единственных терминах, необходимых для ядра
/// маршрутизации и моста.
pub(crate) struct Session {
    pub(crate) reader: ClientReader,
    pub(crate) writer: ClientWriter,
    pub(crate) transport: Option<MtprotoTransport>,
    #[cfg(target_os = "linux")]
    pub(crate) intercepted: Option<Box<Intercepted>>,
}

pub(crate) struct MtprotoTransport {
    /// Знаковый индекс DC: отрицательный для медиа-DC.
    pub(crate) dc_idx: i16,
    pub(crate) proto: ProtoTag,
    /// Транспортная обфускация клиента как `(decrypt, encrypt)` или `None` для простого транспорта.
    pub(crate) obfuscation: Option<(AesCtr256, AesCtr256)>,
}

#[cfg(target_os = "linux")]
pub(crate) struct Intercepted {
    pub(crate) destination: SocketAddr,
    pub(crate) header: Vec<u8>,
    pub(crate) worker_port: crate::router::WorkerPort,
    pub(crate) dc_idx: Option<i16>,
    pub(crate) tcp_observer: Option<Arc<dyn crate::router::TcpObserver>>,
}

impl Session {
    pub(crate) fn mtproto(
        reader: ClientReader,
        writer: ClientWriter,
        transport: MtprotoTransport,
    ) -> Self {
        Self {
            reader,
            writer,
            transport: Some(transport),
            #[cfg(target_os = "linux")]
            intercepted: None,
        }
    }

    pub(crate) fn track_activity(&mut self) -> ClientActivity {
        let activity = ClientActivity(Arc::new(Mutex::new(Instant::now())));
        self.reader.tcp.activity = Some(activity.clone());
        self.writer.tcp.activity = Some(activity.clone());
        activity
    }
}

#[derive(Clone)]
pub(crate) struct ClientActivity(Arc<Mutex<Instant>>);

impl ClientActivity {
    /// Часы, которые запускаются сейчас, для соединения, отличного от [`Session`].
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    pub(crate) fn record(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    pub(crate) async fn wait_for_idle(&self, timeout: Duration) {
        loop {
            let elapsed = self.0.lock().unwrap().elapsed();
            if elapsed >= timeout {
                return;
            }
            // Оставьте таймер на охране до предыдущего срока; активные сеансы необходимо
            // перепроверять только один раз за интервал простоя.
            tokio::time::sleep(timeout - elapsed).await;
        }
    }
}

/// Способ, с помощью которого клиент может связаться с прослушивателем, предложенный пользователю
/// для копирования.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Link {
    /// [`Inbound::NAME`] слушателя, которого он достигает.
    pub(crate) inbound: &'static str,
    /// Для чего нужна ссылка, например. приложение Telegram или служба маршрутизатора.
    pub(crate) label: &'static str,
    pub(crate) url: String,
}

/// Как неудачное рукопожатие разрывает соединение.
pub(crate) enum Reject {
    /// Закройте его сейчас.
    Close,
    /// Слейте до EOF или до истечения срока простоя обычного клиента, чтобы отклоненное рукопожатие
    /// не вызывало немедленного FIN. Писатель тоже удерживается: при сбросе половины записи
    /// отправляется FIN, сам слив сигнала удерживается.
    Drain(ClientReader, ClientWriter),
    /// FakeTLS привет, который не наш: ретранслируем соединение, начиная с `sent`, на реальный сайт
    /// по адресу `domain`, как там ответил бы обычный веб-сервер. Выполняется за пределами
    /// тайм-аута рукопожатия.
    Mask {
        reader: OwnedReadHalf,
        writer: OwnedWriteHalf,
        sent: Vec<u8>,
        domain: String,
    },
}

/// Один протокол слушателя.
pub(crate) trait Inbound: Send + Sync + 'static {
    /// Называет протокол в журналах.
    const NAME: &'static str;

    /// Запустите подтверждение этого протокола на принятом клиенте. [`serve`] ограничивает его
    /// тайм-аутом рукопожатия; Здесь регистрируется отказ, причина которого известна.
    fn handshake(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        config: &Config,
        runtime: &Runtime,
    ) -> impl Future<Output = Result<Session, Reject>> + Send;

    /// Ссылки, которые пользователь копирует в клиент, чтобы связаться с этим прослушивателем по
    /// адресу `addr`.
    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link>;
}

/// Обслуживать одного принятого клиента `inbound` до конца его жизни.
pub(crate) async fn serve<I: Inbound>(
    inbound: &I,
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) {
    if let Some(mark) = config.outbound_mark
        && (runtime.outbound().firewall_mark() != Some(mark)
            || pool.runtime().outbound().firewall_mark() != Some(mark))
    {
        tracing::error!(%peer, "configured outbound mark does not match the runtime and pool");
        return;
    }
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(120));
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        windows
    ))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(30))
        .with_retries(3);
    if let Err(error) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
        debug!("[{}] TCP keepalive configuration failed: {}", peer, error);
    }
    let timeout = Duration::from_secs(config.handshake_timeout);
    let idle_timeout = Duration::from_secs(config.client_idle_timeout);
    // Никакая рука не ждет: результат рукопожатия, включая шифры, остается временным для этого
    // оператора, а не частью состояния сеанса.
    let rest =
        match tokio::time::timeout(timeout, inbound.handshake(stream, peer, &config, &runtime))
            .await
        {
            Ok(Ok(session)) => {
                Either::Left(proxy::serve_session(peer, session, config, pool, runtime))
            }
            Ok(Err(Reject::Drain(reader, writer))) => Either::Right(Either::Left(async move {
                let _writer = writer;
                reader.drain(idle_timeout).await;
            })),
            // Держите дополнительное реле маскировки вне состояния каждого обычного сеанса.
            Ok(Err(Reject::Mask {
                reader,
                writer,
                sent,
                domain,
            })) => Either::Right(Either::Right(Box::pin(async move {
                let outbound = runtime.outbound();
                crate::faketls::faketls_mask(
                    outbound,
                    &domain,
                    443,
                    &sent,
                    reader,
                    writer,
                    idle_timeout,
                )
                .await;
            }))),
            Ok(Err(Reject::Close)) => return,
            Err(_) => {
                debug!("[{}] {} handshake timeout", peer, I::NAME);
                return;
            }
        };
    rest.await;
}

// ─── Слушатели ───────────────────────────────────────────────────────────────

/// Прослушиватель, который включен в конфигурации, еще не привязан.
pub(crate) struct Planned {
    pub(crate) addr: SocketAddr,
    inbound: Arc<dyn Spawn>,
}

impl Planned {
    fn new(addr: SocketAddr, inbound: impl Inbound) -> Self {
        Self {
            addr,
            inbound: Arc::new(inbound),
        }
    }

    pub(crate) fn links(&self, config: &Config) -> Vec<Link> {
        self.inbound.links(self.addr, config)
    }

    pub(crate) async fn bind(self) -> io::Result<Listener> {
        #[cfg(target_os = "linux")]
        if self.inbound.name() == transparent::Transparent::NAME {
            return Ok(Listener {
                socket: transparent::bind(self.addr)?,
                planned: self,
            });
        }
        #[cfg(target_os = "linux")]
        if self.inbound.name() == redirect::Redirect::NAME {
            return Ok(Listener {
                socket: redirect::bind(self.addr)?,
                planned: self,
            });
        }
        Ok(Listener {
            socket: TcpListener::bind(self.addr).await?,
            planned: self,
        })
    }
}

/// Каждый прослушиватель `config` включает сначала MTProto по своему настроенному адресу.
/// Единственное место, где регистрируется протокол прослушивателя: сервер связывает их, и
/// `--print-links` описывает их. `Err` содержит неразбираемый адрес.
pub(crate) fn planned(config: &Config) -> Result<Vec<Planned>, String> {
    #[allow(unused_mut)] // Linux добавляет сокеты TPROXY.
    let mut listeners = if config.transparent {
        Vec::new()
    } else {
        explicit_listeners(config)?
    };
    if let Some(_port) = config.interception_port() {
        #[cfg(not(target_os = "linux"))]
        return Err("--transparent requires Linux".into());
        #[cfg(target_os = "linux")]
        {
            use std::net::{Ipv4Addr, Ipv6Addr};
            crate::transparent::validate(config)?;
            if let Some(ip) = config
                .router
                .as_ref()
                .and_then(|router| router.interception_ip())
            {
                listeners.push(Planned::new(SocketAddr::new(ip, _port), redirect::Redirect));
                return Ok(listeners);
            }
            for addr in [
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), _port),
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), _port),
            ] {
                listeners.push(if config.router.is_some() {
                    Planned::new(addr, redirect::Redirect)
                } else {
                    Planned::new(addr, transparent::Transparent)
                });
            }
        }
    }
    Ok(listeners)
}

fn explicit_listeners(config: &Config) -> Result<Vec<Planned>, String> {
    let host = config.bind_host();
    let mtproto = format!("{}:{}", host, config.port);
    let addr = host
        .parse()
        .map(|ip| SocketAddr::new(ip, config.port))
        .or_else(|_| mtproto.parse())
        .map_err(|_| mtproto)?;
    let mut all = vec![Planned::new(addr, MtProto)];
    if config.socks_enabled {
        all.push(Planned::new(
            SocketAddr::new(config.socks_host, config.socks_port),
            Socks5,
        ));
    }
    Ok(all)
}

/// Связанный слушатель и протокол, по которому он говорит.
pub(crate) struct Listener {
    socket: TcpListener,
    planned: Planned,
}

impl Listener {
    pub(crate) fn name(&self) -> &'static str {
        self.planned.inbound.name()
    }

    /// Привязанный адрес: настроенный адрес с любым разрешенным портом 0.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap_or(self.planned.addr)
    }

    /// Ссылки этого слушателя на адрес, к которому он фактически привязан.
    pub(crate) fn links(&self, config: &Config) -> Vec<Link> {
        self.planned.inbound.links(self.addr(), config)
    }

    /// Обслуживать принятого клиента для выполнения его собственной задачи, которая удерживает
    /// `permit` на протяжении всего срока действия соединения.
    pub(crate) fn spawn(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    ) {
        Arc::clone(&self.planned.inbound).spawn(stream, peer, permit, config, pool, runtime);
    }
}

/// Объектно-безопасная сторона [`Inbound`], чье будущее `handshake` не   имеет имени, которое можно
/// было бы назвать `dyn`. Порождение внутри общей реализации также сохраняет будущее соединение
/// каждого протокола встроенным в его задачу, а не коробочным.
trait Spawn: Send + Sync {
    fn name(&self) -> &'static str;

    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link>;

    fn spawn(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    );
}

impl<I: Inbound> Spawn for I {
    fn name(&self) -> &'static str {
        I::NAME
    }

    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link> {
        Inbound::links(self, addr, config)
    }

    fn spawn(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    ) {
        tokio::spawn(async move {
            let _permit = permit;
            serve(&*self, stream, peer, config, pool, runtime).await;
        });
    }
}

/// Принимает от любого из непустого набора слушателей, который готов.
pub(crate) struct Listeners {
    all: Vec<Listener>,
    next: usize,
}

impl Listeners {
    pub(crate) fn new(all: Vec<Listener>) -> Self {
        assert!(!all.is_empty(), "at least one listener is required");
        Self { all, next: 0 }
    }

    /// Ждать клиента на любом слушателе; с защитой от отмены, например [`TcpListener::accept`].
    /// Каждый вызов далее начинает опрос одного слушателя, поэтому занятый слушатель не может
    /// морить голодом остальных.
    pub(crate) async fn accept(&mut self) -> (&Listener, io::Result<(TcpStream, SocketAddr)>) {
        let start = self.next;
        self.next = (start + 1) % self.all.len();
        let all = &self.all;
        poll_fn(|cx| {
            for offset in 0..all.len() {
                let listener = &all[(start + offset) % all.len()];
                if let Poll::Ready(accepted) = listener.socket.poll_accept(cx) {
                    return Poll::Ready((listener, accepted));
                }
            }
            Poll::Pending
        })
        .await
    }
}

// ─── Клиентский поток ─────────────────────────────────────────────────────────

/// Обычный TCP может начинаться с малого и расти при первом полном чтении. Запись FakeTLS должна
/// помещаться при первом чтении, даже если в противном случае клиент простаивает.
pub(crate) const INITIAL_READ_BUF_SIZE: usize = 1024;

/// При использовании `--listen-faketls-domain` клиентское чтение представляет собой целую запись
/// TLS, а `read_tls_appdata` сообщает о записи, которая не соответствует `Ok(0)` — которую каждый
/// цикл моста считывает как EOF и молча завершает сеанс. Если задать для этого значения тот же
/// допуск, который уже принимает входящее рукопожатие, клиент, который выдает запись немного
/// большего размера, будет работать, по 256 байт на соединение.
pub(crate) const CLIENT_READ_BUF_SIZE: usize = TLS_MAX_RECORD_PAYLOAD + TLS_READ_HEADROOM;

/// Клиентская часть сеанса, с удаленным камуфляжем прослушивателя.
pub(crate) struct ClientReader {
    tcp: TrackedIo<OwnedReadHalf>,
    pending: Option<PendingData>,
    faketls: bool,
}

/// Байты подтверждения, поступившие в ту же запись FakeTLS, что и инициализация MTProto,
/// возвращенные при первых чтениях сеанса.
#[derive(Default)]
pub(crate) struct PendingData {
    data: Vec<u8>,
    offset: usize,
}

impl PendingData {
    pub(crate) fn from_record(data: Vec<u8>, offset: usize) -> Self {
        Self { data, offset }
    }

    fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        let remaining = self.data.get(self.offset..)?;
        if remaining.is_empty() {
            return None;
        }

        let n = std::cmp::min(buf.len(), remaining.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.offset += n;
        if self.offset == self.data.len() {
            self.data = Vec::new();
            self.offset = 0;
        }
        Some(n)
    }
}

impl ClientReader {
    pub(crate) fn into_proxy_reader(self) -> Option<impl AsyncRead + Unpin + Send> {
        (!self.faketls
            && self
                .pending
                .as_ref()
                .is_none_or(|pending| pending.offset >= pending.data.len()))
        .then_some(self.tcp)
    }

    pub(crate) fn new(tcp: OwnedReadHalf, faketls_pending: Option<PendingData>) -> Self {
        Self {
            tcp: TrackedIo::new(tcp),
            faketls: faketls_pending.is_some(),
            pending: faketls_pending,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn replay(&mut self, data: Vec<u8>, offset: usize) {
        debug_assert!(!self.faketls);
        self.pending = Some(PendingData::from_record(data, offset));
    }

    /// Отмените ожидающий маршрут, когда клиент MTProto уйдет. Взгляните так, чтобы первая
    /// транспортная рама моста осталась нетронутой. Поскольку данные уже помещены в очередь,
    /// читаемость остается заданной, поэтому проверьте флаг FIN на таймере.
    pub(crate) async fn wait_for_disconnect(&self, flush_grace: Duration, buffered: bool) {
        let socket = self.tcp.inner.as_ref();
        match socket.peek(&mut [0]).await {
            Err(_) => return,
            Ok(0)
                if !buffered
                    && !self
                        .pending
                        .as_ref()
                        .is_some_and(|p| p.offset < p.data.len()) =>
            {
                return;
            }
            Ok(0) => {}
            Ok(_) => loop {
                match socket.ready(Interest::READABLE | Interest::ERROR).await {
                    Ok(ready) if ready.is_error() => return,
                    Ok(ready) if ready.is_read_closed() => break,
                    Ok(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                    Err(_) => return,
                }
            },
        }
        // Отправитель может наполовину закрыться сразу после своего последнего кадра. Дайте время
        // продолжающемуся набору номера, чтобы передать эти байты в исправный восходящий поток.
        tokio::time::sleep(flush_grace).await;
    }

    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(n) = self.pending.as_mut().and_then(|pending| pending.read(buf)) {
            return Ok(n);
        }
        if self.faketls {
            read_tls_appdata(&mut self.tcp, buf).await
        } else {
            self.tcp.read(buf).await
        }
    }

    pub(crate) fn relay_buffer(&self) -> Vec<u8> {
        vec![
            0;
            if self.faketls {
                CLIENT_READ_BUF_SIZE
            } else {
                INITIAL_READ_BUF_SIZE
            }
        ]
    }

    pub(crate) async fn read_relay(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let n = self.read(buf).await?;
        if n == buf.len() && n < CLIENT_READ_BUF_SIZE {
            buf.resize(CLIENT_READ_BUF_SIZE, 0);
        }
        Ok(n)
    }

    async fn drain(mut self, idle_timeout: Duration) {
        let mut buf = [0; 512];
        loop {
            let read = self.tcp.read(&mut buf);
            let result = if idle_timeout.is_zero() {
                read.await
            } else {
                let Ok(result) = tokio::time::timeout(idle_timeout, read).await else {
                    return;
                };
                result
            };
            if !matches!(result, Ok(1..)) {
                return;
            }
        }
    }
}

pub(crate) struct ClientWriter {
    tcp: TrackedIo<OwnedWriteHalf>,
    faketls: bool,
}

impl ClientWriter {
    pub(crate) fn into_proxy_writer(self) -> Option<impl AsyncWrite + Unpin + Send> {
        (!self.faketls).then_some(self.tcp)
    }

    pub(crate) fn new(tcp: OwnedWriteHalf, faketls: bool) -> Self {
        Self {
            tcp: TrackedIo::new(tcp),
            faketls,
        }
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.faketls {
            write_tls_appdata(&mut self.tcp, data).await
        } else {
            self.tcp.write_all(data).await
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn shutdown(&mut self) -> io::Result<()> {
        self.tcp.shutdown().await
    }
}

// Одна запись FakeTLS или сообщение WebSocket может выполнять несколько операций чтения или записи
// через сокет. Каждая успешная частичная передача продлевает срок простоя.
struct TrackedIo<T> {
    inner: T,
    activity: Option<ClientActivity>,
}

impl<T> TrackedIo<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            activity: None,
        }
    }

    fn record(&self, n: usize) {
        if n != 0
            && let Some(activity) = &self.activity
        {
            activity.record();
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TrackedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.record(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TrackedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.record(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
