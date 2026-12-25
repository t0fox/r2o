//! Разбиение ClientHello для обхода DPI на TLS к Cloudflare.
//!
//! Некоторые сети анализируют TLS-запись ClientHello целиком и режут
//! соединение по имени SNI (`kwsN` или домену зоны). Разбиение одного
//! корректного ClientHello на два допустимых TLS-рекорда (граница внутри
//! SNI) сохраняет протокол TLS, но ломает однопакетные DPI-парсеры.
//! Дополнительно поддерживаются варианты с разрывом TCP-потока, как в
//! Android-портах `tg-ws-proxy`.
//!
//! TLS-конфигурация (набор шифров, расширения) не меняется: обёртка
//! работает только с первым исходящим потоком байтов `rustls`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use clap::ValueEnum;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Sleep;

/// Режим разбиения первого ClientHello.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum TlsSplitMode {
    /// Не разбивать ClientHello (совместимость и отладка).
    Off,
    /// Авто: два корректных TLS-рекорда с границей внутри SNI.
    #[default]
    Auto,
    /// Явное разбиение на два TLS-рекорда внутри SNI.
    Record,
    /// Разрыв TCP-потока внутри имени SNI.
    Sni,
    /// Разрыв TCP-потока после двух байтов заголовка TLS-записи.
    Header2b,
}

impl TlsSplitMode {
    /// Включает ли режим разбиение ClientHello.
    pub fn enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Пауза между двумя частями ClientHello.
///
/// Без неё ядро/сетевой стек может склеить оба фрагмента в один сегмент,
/// и TCP-разбиение (SNI/2B) не сработает. Для TLS-рекордов пауза помогает
/// против DPI, которые собирают TCP-поток перед разбором.
const SPLIT_PAUSE: std::time::Duration = std::time::Duration::from_millis(5);

/// Максимальный размер буферизуемого первого ClientHello.
const MAX_CLIENT_HELLO_RECORD: usize = 16 * 1024 + 5;

/// TCP-поток с разбиением первого ClientHello.
pub struct SplitTcpStream {
    inner: TcpStream,
    mode: TlsSplitMode,
    inbound: Vec<u8>,
    outbound: Vec<u8>,
    out_pos: usize,
    pause_at: Option<usize>,
    pause: Option<Pin<Box<Sleep>>>,
    passthrough: bool,
}

impl std::fmt::Debug for SplitTcpStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SplitTcpStream")
            .field("mode", &self.mode)
            .field("queued", &self.outbound.len().saturating_sub(self.out_pos))
            .finish()
    }
}

impl SplitTcpStream {
    /// Обернуть TCP-поток, разбивая ClientHello в заданном режиме.
    pub fn new(inner: TcpStream, mode: TlsSplitMode) -> Self {
        let passthrough = !mode.enabled();
        Self {
            inner,
            mode,
            inbound: Vec::new(),
            outbound: Vec::new(),
            out_pos: 0,
            pause_at: None,
            pause: None,
            passthrough,
        }
    }

    /// Адрес удалённой стороны.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    /// Отключить алгоритм Нейгла на нижележащем сокете.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }

    fn finish_plain(&mut self, data: &[u8]) {
        self.outbound.clear();
        self.outbound.extend_from_slice(&self.inbound);
        self.outbound.extend_from_slice(data);
        self.inbound.clear();
        self.out_pos = 0;
        self.pause_at = None;
        self.passthrough = true;
    }

    fn queue_split_or_plain(&mut self, record: &[u8], tail: &[u8]) {
        self.outbound.clear();
        self.inbound.clear();
        self.out_pos = 0;
        self.passthrough = true;
        match split_client_hello(record, self.mode) {
            Some((bytes, pause_at)) => {
                self.outbound.extend_from_slice(&bytes);
                self.outbound.extend_from_slice(tail);
                self.pause_at = Some(pause_at);
            }
            None => {
                self.outbound.extend_from_slice(record);
                self.outbound.extend_from_slice(tail);
                self.pause_at = None;
            }
        }
    }

    /// Дописать накопленный ClientHello, если rustls почему-то не прислал
    /// полный TLS-рекорд одним вызовом, а уже требует flush.
    fn flush_incomplete_client_hello(&mut self) {
        if self.inbound.is_empty() {
            return;
        }
        let buffered = std::mem::take(&mut self.inbound);
        self.finish_plain(&buffered);
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.outbound.len() {
            if self.pause_at == Some(self.out_pos) && self.pause.is_none() {
                self.pause = Some(Box::pin(tokio::time::sleep(SPLIT_PAUSE)));
            }
            if let Some(sleep) = self.pause.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            self.pause = None;
            let end = match self.pause_at {
                Some(pos) if self.out_pos < pos => pos,
                _ => self.outbound.len(),
            };
            match Pin::new(&mut self.inner).poll_write(cx, &self.outbound[self.out_pos..end]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "не удалось записать ClientHello",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.outbound.is_empty() {
            self.outbound.clear();
            self.pause_at = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SplitTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        if this.out_pos < this.outbound.len() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.passthrough {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let accepted = buf.len();
        this.inbound.extend_from_slice(buf);
        if this.inbound.len() < 5 {
            return Poll::Ready(Ok(accepted));
        }
        if this.inbound[0] != 0x16 || this.inbound[1] != 0x03 {
            let buffered = std::mem::take(&mut this.inbound);
            this.finish_plain(&buffered);
            let _ = this.poll_flush_pending(cx);
            return Poll::Ready(Ok(accepted));
        }
        let record_len = u16::from_be_bytes([this.inbound[3], this.inbound[4]]) as usize;
        let total = 5 + record_len;
        if record_len == 0 || total > MAX_CLIENT_HELLO_RECORD {
            let buffered = std::mem::take(&mut this.inbound);
            this.finish_plain(&buffered);
            let _ = this.poll_flush_pending(cx);
            return Poll::Ready(Ok(accepted));
        }
        if this.inbound.len() >= total {
            let buffered = std::mem::take(&mut this.inbound);
            this.queue_split_or_plain(&buffered[..total], &buffered[total..]);
            let _ = this.poll_flush_pending(cx);
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.out_pos < this.outbound.len() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        } else if !this.passthrough && !this.inbound.is_empty() {
            this.flush_incomplete_client_hello();
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.out_pos < this.outbound.len() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Разбить одну TLS-запись ClientHello на две или указать точку TCP-разрыва.
///
/// Возвращает новые байты для отправки и смещение паузы. Для `Record`/`Auto`
/// это два самостоятельных TLS-рекорда с одинаковой версией и границей внутри
/// SNI; для `Sni`/`Header2b` исходная запись сохраняется, а пауза задаёт
/// разрыв TCP-потока.
pub(crate) fn split_client_hello(record: &[u8], mode: TlsSplitMode) -> Option<(Vec<u8>, usize)> {
    if record.len() < 6 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let total = 5 + record_len;
    if total != record.len() || total < 10 {
        return None;
    }
    let sni = find_sni_split_offset(record).filter(|offset| *offset > 5 && *offset < total);
    match mode {
        TlsSplitMode::Off => None,
        TlsSplitMode::Auto | TlsSplitMode::Record => {
            let split = sni.unwrap_or(5 + record_len / 2);
            if split <= 5 || split >= total {
                return None;
            }
            let first_payload = split - 5;
            let second_payload = total - split;
            if first_payload == 0
                || second_payload == 0
                || first_payload > u16::MAX as usize
                || second_payload > u16::MAX as usize
            {
                return None;
            }
            let mut out = Vec::with_capacity(total + 5);
            out.push(0x16);
            out.push(record[1]);
            out.push(record[2]);
            out.extend_from_slice(&(first_payload as u16).to_be_bytes());
            out.extend_from_slice(&record[5..split]);
            out.push(0x16);
            out.push(record[1]);
            out.push(record[2]);
            out.extend_from_slice(&(second_payload as u16).to_be_bytes());
            out.extend_from_slice(&record[split..]);
            Some((out, 5 + first_payload))
        }
        TlsSplitMode::Sni => {
            let split = sni.unwrap_or(5 + record_len / 2);
            if split <= 1 || split >= total {
                return None;
            }
            Some((record.to_vec(), split))
        }
        TlsSplitMode::Header2b => {
            if total <= 2 {
                return None;
            }
            Some((record.to_vec(), 2))
        }
    }
}

/// Найти смещение середины имени SNI внутри TLS-записи ClientHello.
pub(crate) fn find_sni_split_offset(record: &[u8]) -> Option<usize> {
    if record.len() < 43 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        return None;
    }
    let mut pos = 43usize;
    let session_id_len = *record.get(pos)? as usize;
    pos = pos.checked_add(1 + session_id_len)?;
    let suites_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + suites_len)?;
    let compression_len = *record.get(pos)? as usize;
    pos = pos.checked_add(1 + compression_len)?;
    let extensions_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2;
    let extensions_end = pos.checked_add(extensions_len)?.min(record.len());
    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > extensions_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = record[pos + 2];
            let host_len = u16::from_be_bytes([record[pos + 3], record[pos + 4]]) as usize;
            let host_start = pos + 5;
            if name_type == 0 && host_len >= 2 && host_start + host_len <= ext_end {
                return Some(host_start + host_len / 2);
            }
        }
        pos = ext_end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        let mut ext = Vec::new();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len = body.len() as u32;
        handshake.extend_from_slice(&len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn record_split_creates_two_valid_records_with_sni_boundary() {
        let record = client_hello_with_sni("kws2.pool.example");
        let split = find_sni_split_offset(&record).unwrap();
        let (out, pause) = split_client_hello(&record, TlsSplitMode::Auto).unwrap();
        assert_eq!(pause, split);
        assert_eq!(&out[..3], &[0x16, 0x03, 0x01]);
        let first_len = u16::from_be_bytes([out[3], out[4]]) as usize;
        assert_eq!(5 + first_len, pause);
        let second = &out[5 + first_len..];
        assert_eq!(&second[..3], &[0x16, 0x03, 0x01]);
        let second_len = u16::from_be_bytes([second[3], second[4]]) as usize;
        assert_eq!(second.len(), 5 + second_len);
        let mut payload = Vec::new();
        payload.extend_from_slice(&out[5..pause]);
        payload.extend_from_slice(&second[5..]);
        assert_eq!(payload, &record[5..]);
        let host = b"kws2.pool.example";
        let host_start = split - host.len() / 2;
        assert_eq!(&record[host_start..host_start + host.len()], host);
    }

    #[test]
    fn tcp_split_modes_keep_record_and_set_pause_offset() {
        let record = client_hello_with_sni("kws2.pool.example");
        let (out, pause) = split_client_hello(&record, TlsSplitMode::Sni).unwrap();
        assert_eq!(out, record);
        assert_eq!(pause, find_sni_split_offset(&record).unwrap());
        let (out, pause) = split_client_hello(&record, TlsSplitMode::Header2b).unwrap();
        assert_eq!(out, record);
        assert_eq!(pause, 2);
        assert!(split_client_hello(&record, TlsSplitMode::Off).is_none());
    }

    #[test]
    fn non_client_hello_is_not_split() {
        let mut record = client_hello_with_sni("pool.example");
        record[5] = 0x02;
        assert!(split_client_hello(&record, TlsSplitMode::Auto).is_none());
    }

    #[tokio::test]
    async fn split_stream_works_with_real_rustls_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let _ = crate::ring_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["pool.example".into()]).unwrap();
        let der = rustls_pki_types::CertificateDer::from(cert.serialize_der().unwrap());
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(
                std::sync::Arc::new(crate::ring_provider()),
            )
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key.into())
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(
                std::sync::Arc::new(crate::ring_provider()),
            )
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
                .accept(tcp)
                .await
                .unwrap();
            let mut ping = [0u8; 4];
            tls.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        });
        let tcp = TcpStream::connect(address).await.unwrap();
        let stream = SplitTcpStream::new(tcp, TlsSplitMode::Auto);
        let name = rustls_pki_types::ServerName::try_from("pool.example".to_string()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(client_config)
            .connect(name, stream)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        let mut pong = [0u8; 4];
        tls.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn split_stream_handles_fragmented_client_hello_writes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let record = client_hello_with_sni("kws2.pool.example");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 5];
            tcp.read_exact(&mut first).await.unwrap();
            assert_eq!(first[0], 0x16);
            let len = u16::from_be_bytes([first[3], first[4]]) as usize;
            let mut payload = vec![0u8; len];
            tcp.read_exact(&mut payload).await.unwrap();
            let mut second = [0u8; 5];
            tcp.read_exact(&mut second).await.unwrap();
            let len2 = u16::from_be_bytes([second[3], second[4]]) as usize;
            let mut payload2 = vec![0u8; len2];
            tcp.read_exact(&mut payload2).await.unwrap();
            payload.extend_from_slice(&payload2);
            payload
        });
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut stream = SplitTcpStream::new(tcp, TlsSplitMode::Auto);
        stream.write_all(&record[..10]).await.unwrap();
        stream.write_all(&record[10..]).await.unwrap();
        stream.flush().await.unwrap();
        let joined = server.await.unwrap();
        assert_eq!(joined, record[5..]);
    }

    #[tokio::test]
    async fn split_stream_writes_two_valid_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let record = client_hello_with_sni("kws2.pool.example");
        let expected_split = find_sni_split_offset(&record).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut first_header = [0u8; 5];
            tcp.read_exact(&mut first_header).await.unwrap();
            assert_eq!(first_header[0], 0x16);
            let first_len = u16::from_be_bytes([first_header[3], first_header[4]]) as usize;
            let mut first_payload = vec![0u8; first_len];
            tcp.read_exact(&mut first_payload).await.unwrap();
            let mut second_header = [0u8; 5];
            tcp.read_exact(&mut second_header).await.unwrap();
            assert_eq!(second_header[0], 0x16);
            let second_len = u16::from_be_bytes([second_header[3], second_header[4]]) as usize;
            let mut second_payload = vec![0u8; second_len];
            tcp.read_exact(&mut second_payload).await.unwrap();
            (5 + first_len, first_payload, second_payload)
        });

        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut stream = SplitTcpStream::new(tcp, TlsSplitMode::Auto);
        stream.write_all(&record).await.unwrap();
        stream.flush().await.unwrap();
        let (pause, first, second) = server.await.unwrap();
        assert_eq!(pause, expected_split);
        let mut joined = first;
        joined.extend_from_slice(&second);
        assert_eq!(joined, record[5..]);
        // После первого ClientHello поток пропускает данные без изменений.
        stream.write_all(b"app-data").await.unwrap();
        stream.flush().await.unwrap();
    }
}
